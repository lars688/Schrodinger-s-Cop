#!/usr/bin/env node
// Entry point of the gate runner. See src/cli.mjs for the options and exit codes.

import { main } from '../src/cli.mjs';

process.exitCode = await main(process.argv.slice(2));
