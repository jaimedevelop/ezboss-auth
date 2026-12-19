import { APIError, createAuthEndpoint, createAuthMiddleware, sessionMiddleware } from 'better-auth/api';
import { deleteSessionCookie, expireCookie, setSessionCookie } from 'better-auth/cookies';
import type { GenericEndpointContext } from 'better-auth';
import { z } from 'zod';

function cookie(ctx: GenericEndpointContext) {
  return ctx.context.createAuthCookie('browser_accounts');
}

async function savedTokens(ctx: GenericEndpointContext) {
  const value = await ctx.getSignedCookie(cookie(ctx).name, ctx.context.secret);
  return value ? value.split(',').filter(Boolean) : [];
}

export function browserAccounts(origin: string) {
  return {
    id: 'browser-accounts',
    endpoints: {
      browserAccounts: createAuthEndpoint('/browser-accounts', {
        method: 'POST', requireHeaders: true, use: [sessionMiddleware],
        body: z.object({ action: z.enum(['list', 'add', 'switch', 'remove']), id: z.string().optional() }),
      }, async ctx => {
        if (ctx.headers.get('origin') !== origin || ctx.headers.get('x-ezboss-csrf') !== '1') {
          throw new APIError('FORBIDDEN');
        }
        const current = ctx.context.session;
        const tokens = await savedTokens(ctx);
        const saved = tokens.length
          ? await ctx.context.internalAdapter.findSessions(tokens, { onlyActiveSessions: true }) : [];
        const accounts = [current, ...saved].filter((item, index, all) =>
          item.session.expiresAt > new Date() && all.findIndex(other => other.user.id === item.user.id) === index);
        if (ctx.body.action === 'list') {
          return ctx.json(accounts.map(({ user }) => ({ id: user.id, email: user.email, image: user.image ?? null })));
        }
        const { action, id } = ctx.body;
        const target = accounts.find(item => item.user.id === id);
        let parked = accounts;
        let activeRemoved = false;
        if (action === 'remove') {
          const removed = id === undefined ? current : target;
          if (!removed) throw new APIError('UNAUTHORIZED');
          const remaining = accounts.filter(item => item.user.id !== removed.user.id);
          const revoked = [current, ...saved].filter(item => item.user.id === removed.user.id);
          await ctx.context.internalAdapter.deleteSessions(revoked.map(item => item.session.token));
          activeRemoved = removed === current;
          if (activeRemoved) {
            if (remaining.length) await setSessionCookie(ctx, remaining[0]);
            else deleteSessionCookie(ctx);
          }
          parked = remaining.slice(1);
        } else if (action === 'switch') {
          if (!target) throw new APIError('UNAUTHORIZED');
          await setSessionCookie(ctx, target);
          parked = accounts.filter(item => item !== target);
        } else if (accounts.length >= 10) {
          throw new APIError('BAD_REQUEST', { code: 'ACCOUNT_LIMIT', message: 'Account limit reached' });
        }
        const config = cookie(ctx);
        if (parked.length) {
          await ctx.setSignedCookie(config.name, parked.map(item => item.session.token).join(','),
            ctx.context.secret, { ...config.attributes, maxAge: ctx.context.options.session?.expiresIn });
        } else {
          expireCookie(ctx, config);
        }
        return ctx.json({ success: true, activeRemoved, signedOut: activeRemoved && accounts.length === 1 });
      }),
    },
    hooks: { before: [{
      matcher: (ctx: { path?: string }) => ctx.path === '/sign-out',
      handler: createAuthMiddleware(async ctx => {
        const tokens = await savedTokens(ctx);
        if (tokens.length) {
          await ctx.context.internalAdapter.deleteSessions(tokens);
          expireCookie(ctx, cookie(ctx));
        }
      }),
    }] },
  };
}
