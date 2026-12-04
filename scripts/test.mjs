/**
 * In-process test runner.
 *
 * `node --test test/*.test.js` spawns one child per file, which some sandboxes
 * refuse (spawn EPERM) and which costs a process per file on every run. Importing the
 * files into one process keeps `node:test` semantics and needs no child.
 */

import { readdir } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const directory = path.join(here, '..', 'test')
const files = (await readdir(directory))
  .filter((name) => name.endsWith('.test.js'))
  .sort()

if (files.length === 0) {
  process.stderr.write('no test files found\n')
  process.exitCode = 1
} else {
  for (const file of files) {
    await import(pathToFileURL(path.join(directory, file)).href)
  }
}