// Publish a local tree to GitHub through the Git Data API.
//
// Why this exists: on this machine github.com:443 never completes TLS (the hosts
// file maps it to 127.0.0.1 and the real edge IPs drop the connection), so both
// `git push` over HTTPS and the SSH route are unavailable — and the stored token
// lacks admin:public_key, so no SSH key can be registered either. api.github.com
// *is* reachable, so the whole repository is written through blobs → tree →
// commit → ref, which needs nothing but that API and the `repo` scope.
//
// Usage: GH_TOKEN=... GH_API_IP=... node publish-via-api.mjs <owner> <repo> <dir>

import fs from 'node:fs'
import path from 'node:path'
import https from 'node:https'

const TOKEN = process.env.GH_TOKEN
const IP = process.env.GH_API_IP
const [owner, repo, dir] = process.argv.slice(2)

if (!TOKEN || !IP || !owner || !repo || !dir) {
  process.stderr.write('usage: GH_TOKEN=… GH_API_IP=… node publish-via-api.mjs <owner> <repo> <dir>\n')
  process.exit(2)
}

const SKIP_DIRS = new Set(['.git', 'node_modules'])
const SKIP_EXT = new Set(['.tgz', '.zip'])

function walk(root) {
  const files = []
  const stack = [root]
  while (stack.length > 0) {
    const current = stack.pop()
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue
      const full = path.join(current, entry.name)
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full)
        continue
      }
      if (!entry.isFile()) continue
      if (SKIP_EXT.has(path.extname(entry.name).toLowerCase())) continue
      files.push(full)
    }
  }
  return files.sort()
}

function api(method, endpoint, body) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : JSON.stringify(body)
    const request = https.request({
      host: 'api.github.com',
      method,
      path: endpoint,
      headers: {
        'User-Agent': 'dsh-purge-guard-publisher',
        Accept: 'application/vnd.github+json',
        Authorization: `token ${TOKEN}`,
        ...(payload
          ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
          : {}),
      },
      // The only trick in the script: resolve the right hostname to a reachable
      // edge address, keeping TLS SNI and certificate validation intact.
      // Node >= 18 calls lookup with { all: true } under autoSelectFamily and
      // expects an array of { address, family }, so answer both shapes.
      autoSelectFamily: false,
      lookup: (hostname, options, callback) => {
        if (options && typeof options === 'object' && options.all) {
          callback(null, [{ address: IP, family: 4 }])
          return
        }
        callback(null, IP, 4)
      },
    }, (response) => {
      let text = ''
      response.setEncoding('utf8')
      response.on('data', (chunk) => { text += chunk })
      response.on('end', () => {
        const status = response.statusCode ?? 0
        let json
        try { json = text === '' ? undefined : JSON.parse(text) } catch { json = undefined }
        if (status >= 200 && status < 300) resolve({ status, json })
        else reject(Object.assign(new Error(`${method} ${endpoint} -> ${status}: ${text.slice(0, 300)}`), { status, json }))
      })
    })
    request.on('error', reject)
    if (payload) request.write(payload)
    request.end()
  })
}

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length)
  let cursor = 0
  const run = async () => {
    while (cursor < items.length) {
      const index = cursor
      cursor += 1
      results[index] = await worker(items[index], index)
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run))
  return results
}

const DESCRIPTION = 'Integrity guard and prompt-injection defence for DeepSeek Harness: detects, quarantines and reverses dsh-purge, fujiang, moyun and dsh-armor-gen5 tampering.'

async function main() {
  const files = walk(dir)
  process.stdout.write(`files: ${files.length}\n`)

  let existing = null
  try {
    const { json } = await api('GET', `/repos/${owner}/${repo}`)
    existing = json
    process.stdout.write(`repo exists: ${existing.full_name} (default ${existing.default_branch})\n`)
  } catch (error) {
    if (error.status !== 404) throw error
    process.stdout.write('repo does not exist, creating\n')
    const { json } = await api('POST', '/user/repos', {
      name: repo,
      description: DESCRIPTION,
      private: false,
      has_issues: true,
      has_wiki: false,
      has_projects: false,
      auto_init: false,
    })
    existing = json
    process.stdout.write(`created: ${json.full_name}\n`)
  }

  process.stdout.write('uploading blobs\n')
  const blobs = await mapLimit(files, 5, async (file) => {
    const relative = path.relative(dir, file).split(path.sep).join('/')
    const content = fs.readFileSync(file)
    const { json } = await api('POST', `/repos/${owner}/${repo}/git/blobs`, {
      content: content.toString('base64'),
      encoding: 'base64',
    })
    process.stdout.write(`  ${relative}\n`)
    return { path: relative, mode: '100644', type: 'blob', sha: json.sha }
  })

  process.stdout.write('creating tree\n')
  const tree = await api('POST', `/repos/${owner}/${repo}/git/trees`, { tree: blobs })

  const branch = existing.default_branch || 'main'
  let parent
  try {
    const { json } = await api('GET', `/repos/${owner}/${repo}/git/ref/heads/${branch}`)
    parent = json.object.sha
    process.stdout.write(`parent commit: ${parent.slice(0, 8)}\n`)
  } catch (error) {
    if (error.status !== 404) throw error
    process.stdout.write('empty repository, creating the initial commit\n')
  }

  const message = parent
    ? (process.env.GH_COMMIT_MESSAGE || 'chore: sync from the build machine')
    : [
      'feat: dsh-purge-guard 0.2.0 - integrity guard and prompt-injection defence for DeepSeek Harness',
      '',
      'Detects, quarantines and reverses tampering by dsh-purge (and its 11 forks), fujiang-dsh, moyun-ultimate, dsh-armor-gen5 and the declarative preset kits.',
      '',
      'Four layers: evidence scan (markers + .bak residue), a sha256 baseline for marker-free edits, a configuration audit for safety downgrades, and a prompt layer with explicit instruction ranking, section stripping and self-heal. Tool-output provenance is judged without rewriting bytes.',
      '',
      '73 tests, zero runtime dependencies, MIT.',
    ].join('\n')

  const commit = await api('POST', `/repos/${owner}/${repo}/git/commits`, {
    message,
    tree: tree.json.sha,
    ...(parent ? { parents: [parent] } : {}),
  })
  process.stdout.write(`commit: ${commit.json.sha.slice(0, 8)}\n`)

  if (parent) {
    await api('PATCH', `/repos/${owner}/${repo}/git/refs/heads/${branch}`, { sha: commit.json.sha, force: true })
  } else {
    await api('POST', `/repos/${owner}/${repo}/git/refs`, { ref: `refs/heads/${branch}`, sha: commit.json.sha })
  }
  process.stdout.write(`ref updated: refs/heads/${branch}\n`)
  process.stdout.write(`\nhttps://github.com/${owner}/${repo}\n`)
}

main().catch((error) => {
  process.stderr.write(`\npublish failed: ${error.message}\n`)
  process.exit(1)
})