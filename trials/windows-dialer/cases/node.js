// Each line that this prints is "ok" or "FAIL", and a name.
const { spawnSync } = require('child_process')
const http = require('http')
const https = require('https')
const net = require('net')

const text = (url, more = {}) => new Promise((done, failed) => {
  const { body, ...options } = more
  const request = (url.startsWith('https') ? https : http).request(url, options, (answer) => {
    const parts = []
    answer.on('data', (part) => parts.push(part))
    answer.on('end', () => done(Buffer.concat(parts)))
  })
  request.on('error', failed)
  request.setTimeout(20000, () => request.destroy(new Error('timeout')))
  request.end(body)
})
const check = async (name, work) => {
  const start = Date.now()
  let result
  try { result = await work() } catch (error) { result = error.code || String(error) }
  console.log(`${result === true ? 'ok' : 'FAIL'} node ${name} ${Date.now() - start}ms ${result === true ? '' : result}`)
}
const fails = (work) => work.then(() => 'it got through', (error) => error.message === 'timeout' ? 'timeout' : true)

async function main () {
  if (process.argv[2] === 'child') {
    return check(`child ${process.argv[3]}`, async () => String(await text('http://api.trial.test/')) === 'hello from api.trial.test')
  }
  await check('http', async () => String(await text('http://api.trial.test/')) === 'hello from api.trial.test')
  await check('https', async () => String(await text('https://api.trial.test/', { rejectUnauthorized: false })) === 'hello from api.trial.test')
  // Wine 9 fails here without the library as well: it does not know an option
  // that only fetch sets before it connects.
  net.Socket.prototype.setKeepAlive = function () { return this }
  await check('fetch', async () => (await (await fetch('http://api.trial.test/')).text()) === 'hello from api.trial.test')
  await check('address', async () => String(await text('http://203.0.113.5/')) === 'hello from 203.0.113.5')
  await check('server speaks first', () => new Promise((done) => {
    const socket = net.connect(25, 'mail.trial.test')
    let all = ''
    socket.on('data', (data) => { if (!all) socket.write('hi\r\n'); all += data })
    socket.on('error', (error) => done(error.code))
    socket.on('end', () => done(all === '220 ready\r\n250 hi\r\n' || JSON.stringify(all)))
  }))
  await check('denied name', () => fails(text('http://other.trial.test/')))
  await check('denied port', () => fails(text('http://api.trial.test:81/')))
  await check('denied address', () => fails(text('http://203.0.113.6/')))
  await check('big', async () => {
    const data = await text('http://api.trial.test/big')
    return data.length === 20480000 && data.every((byte, at) => byte === at % 256)
  })
  const sent = Buffer.alloc(5000000, 'abcdefg')
  await check('upload', async () => (await text('http://api.trial.test/echo', { method: 'POST', body: sent })).equals(sent))
  await check('200 at once', async () => {
    const all = await Promise.all(Array.from({ length: 200 }, (_, at) => text('http://api.trial.test/echo', { method: 'POST', body: `n${at}`, agent: false })))
    return all.every((data, at) => String(data) === `n${at}`)
  })
  await check('own server', () => new Promise((done) => {
    const server = http.createServer((_, answer) => answer.end('own')).listen(0, '127.0.0.1', async () => {
      const data = await text(`http://localhost:${server.address().port}/`).catch((error) => error.code)
      server.close()
      done(String(data) === 'own' || String(data))
    })
  }))
  await check('listed port of this machine', async () => String(await text('http://localhost:8123/')) === 'hello from localhost:8123')
  const child = (name, program, args, more) => {
    const { stdout, error } = spawnSync(program, args, { encoding: 'utf8', ...more })
    console.log(stdout.includes('ok node child') ? `ok node starts ${name}` : `FAIL node starts ${name} ${error || stdout}`)
  }
  child('node', process.execPath, [__filename, 'child', 'direct'])
  child('cmd, which starts node', 'cmd.exe', ['/d', '/s', '/c', `"${process.execPath}" ${__filename} child cmd`], { windowsVerbatimArguments: true })
  process.exit(0)
}
main()
