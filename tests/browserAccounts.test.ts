import test from 'node:test';
import assert from 'node:assert/strict';
import { betterAuth } from 'better-auth';
import { browserAccounts } from '../src/services/browserAccounts.js';

for (const mode of ['all', 'individual']) test(`browser accounts sign out: ${mode}`, async () => {
  const origin = 'http://localhost:3000';
  const auth = betterAuth({ baseURL: origin, session:{cookieCache:{enabled:false}}, secret: crypto.randomUUID(), emailAndPassword: { enabled:true },
    plugins:[browserAccounts(origin)] });
  const jar = new Map<string,string>();
  const cookies = () => [...jar.values()].join('; ');
  async function request(path:string, body?:object, cookie = cookies()) {
    const response = await auth.handler(new Request(origin+'/api/auth/'+path, {
      method:body?'POST':'GET', headers:{origin, cookie, 'content-type':'application/json','x-ezboss-csrf':'1'},
      body:JSON.stringify(body),
    }));
    for (const value of response.headers.getSetCookie()) {
      const pair = value.split(';')[0];
      jar.set(pair.split('=')[0],pair);
    }
    assert.equal(response.status,200,path);
    return response.json();
  }
  const accounts = (action:string,id?:string) => request('browser-accounts',{action,id});
  const sessions:string[] = [];
  for (const name of ['one','two','three']) {
    if (sessions.length) await accounts('add');
    await request('sign-up/email',{name,email:name+'@example.com',password:crypto.randomUUID()});
    sessions.push(cookies());
  }
  const list = await accounts('list');
  assert.equal(list.length,3);
  assert.deepEqual(Object.keys(list[0]).sort(),['email','id','image']);
  for (const item of list.slice(1)) {
    await accounts('switch',item.id);
    assert.equal((await request('get-session')).user.email,item.email);
  }
  if (mode === 'all') {
    await request('sign-out',{});
  } else {
    const [active, other, last] = await accounts('list');
    assert.equal((await accounts('remove', other.id)).activeRemoved, false);
    assert.deepEqual((await accounts('list')).map((item:{id:string}) => item.id), [active.id,last.id]);
    assert.deepEqual(await accounts('remove'), { success: true, activeRemoved: true, signedOut: false });
    assert.equal((await request('get-session')).user.id,last.id);
    assert.equal((await accounts('remove',last.id)).signedOut, true);
    assert.equal(await request('get-session'), null);
  }
  for (const cookie of sessions) assert.equal((await request('get-session',undefined,cookie))?.user.email,undefined);
});
