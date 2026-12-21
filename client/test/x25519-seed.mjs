// Writes X25519-only data the way sealbase-client 0.5 did, for the post-quantum
// upgrade checks in e2e.mjs. Run it with that client, against any server ≥ 0.4:
//
//   npm pack sealbase-client@0.5.0 && tar xf sealbase-client-0.5.0.tgz   (needs libsodium-wrappers-sumo)
//   OLD_CLIENT=/abs/path/package/dist/index.js BASE_URL=… node test/x25519-seed.mjs
//
// Prints the JSON to pass as X25519=… to e2e.mjs.
const { createClient, MemoryStorage } = await import(process.env.OLD_CLIENT)
const stamp = Date.now().toString(36)
const make = async (name) => {
  const storage = new MemoryStorage()
  const c = createClient({ baseUrl: process.env.BASE_URL, storage, cacheStore: 'memory' })
  await c.init()
  const username = `${name}_${stamp}`
  await c.session.register(username, `${name} passphrase`)
  await c.session.login(username, `${name} passphrase`)
  return { c, username, storage }
}
const owner = await make('olga')
const editor = await make('emil')
const viewer = await make('vera')
const invited = await make('ivan')
const app = await owner.c.createApp('demo', { name: 'Old wraps' })
await app.createMany(Array.from({ length: 7 }, (_, i) => ({ type: 'reading', data: { i } })))
await app.share(editor.username, 'editor')
await app.share(viewer.username, 'viewer')
await app.share(invited.username, 'viewer')
await editor.c.acceptShare(app.id)
await viewer.c.acceptShare(app.id)
console.log(JSON.stringify({
  appId: app.id,
  owner: owner.username, editor: editor.username, viewer: viewer.username, invited: invited.username,
  ownerSession: owner.storage.getItem('sealbase.session.v1'),
}))
process.exit(0)
