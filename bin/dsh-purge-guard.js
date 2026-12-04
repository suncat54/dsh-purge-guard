#!/usr/bin/env node
/**
 * Thin executable wrapper so `npx dsh-purge-guard`, a global install and a
 * linked checkout all behave identically.
 */

import process from 'node:process'
import { main } from '../src/cli.js'

process.exitCode = await main(process.argv.slice(2))