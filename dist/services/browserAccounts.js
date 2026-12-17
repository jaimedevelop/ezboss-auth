import { APIError, createAuthEndpoint, createAuthMiddleware, sessionMiddleware } from 'better-auth/api';
import { expireCookie, setSessionCookie } from 'better-auth/cookies';
import { z } from 'zod';
function cookie(ctx) {
    return ctx.context.createAuthCookie('browser_accounts');
}
async function savedTokens(ctx) {
    const value = await ctx.getSignedCookie(cookie(ctx).name, ctx.context.secret);
    return value ? value.split(',').filter(Boolean) : [];
}
export function browserAccounts(origin) {
    return {
        id: 'browser-accounts',
        endpoints: {
            browserAccounts: createAuthEndpoint('/browser-accounts', {
                method: 'POST', requireHeaders: true, use: [sessionMiddleware],
                body: z.object({ action: z.enum(['list', 'add', 'switch']), id: z.string().optional() }),
            }, async (ctx) => {
                if (ctx.headers.get('origin') !== origin || ctx.headers.get('x-ezboss-csrf') !== '1') {
                    throw new APIError('FORBIDDEN');
                }
                const current = ctx.context.session;
                const tokens = await savedTokens(ctx);
                const saved = tokens.length
                    ? await ctx.context.internalAdapter.findSessions(tokens, { onlyActiveSessions: true }) : [];
                const accounts = [current, ...saved].filter((item, index, all) => item.session.expiresAt > new Date() && all.findIndex(other => other.user.id === item.user.id) === index);
                if (ctx.body.action === 'list') {
                    return ctx.json(accounts.map(({ user }) => ({ id: user.id, email: user.email, image: user.image ?? null })));
                }
                const target = accounts.find(item => item.user.id === ctx.body.id);
                if (ctx.body.action === 'switch') {
                    if (!target)
                        throw new APIError('UNAUTHORIZED');
                    await setSessionCookie(ctx, target);
                }
                else if (accounts.length >= 10) {
                    throw new APIError('BAD_REQUEST', { code: 'ACCOUNT_LIMIT', message: 'Account limit reached' });
                }
                const parked = accounts.filter(item => item !== target || ctx.body.action === 'add');
                const config = cookie(ctx);
                await ctx.setSignedCookie(config.name, parked.map(item => item.session.token).join(','), ctx.context.secret, { ...config.attributes, maxAge: ctx.context.options.session?.expiresIn });
                return ctx.json({ success: true });
            }),
        },
        hooks: { before: [{
                    matcher: (ctx) => ctx.path === '/sign-out',
                    handler: createAuthMiddleware(async (ctx) => {
                        const tokens = await savedTokens(ctx);
                        if (tokens.length) {
                            await ctx.context.internalAdapter.deleteSessions(tokens);
                            expireCookie(ctx, cookie(ctx));
                        }
                    }),
                }] },
    };
}
