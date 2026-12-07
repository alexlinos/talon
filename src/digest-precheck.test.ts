import { describe, it, expect } from 'vitest';
import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { DIGEST_PRECHECK_SCRIPT } from './digest-precheck.js';

// Run the script with a fake mysql-query on PATH; return its parsed last line.
function run(fakeMysql: string): { wakeAgent: boolean; data?: unknown } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'precheck-'));
  fs.writeFileSync(path.join(dir, 'mysql-query'), fakeMysql, { mode: 0o755 });
  const script = path.join(dir, 'task.sh');
  fs.writeFileSync(script, DIGEST_PRECHECK_SCRIPT, { mode: 0o755 });
  const out = execFileSync('bash', [script], {
    env: { ...process.env, PATH: `${dir}:${process.env.PATH}` },
  }).toString();
  return JSON.parse(out.trim().split('\n').pop()!);
}

describe('digest pre-check script', () => {
  it('does not wake the model when there are no new alerts', () => {
    expect(
      run(`#!/bin/bash\necho '{"rowcount":1,"rows":[{"n":0}]}'`).wakeAgent,
    ).toBe(false);
  });
  it('wakes the model with the count when there are alerts', () => {
    expect(run(`#!/bin/bash\necho '{"rowcount":1,"rows":[{"n":3}]}'`)).toEqual({
      wakeAgent: true,
      data: { open_alerts_last_15m: 3 },
    });
  });
  it('fails open when the query fails', () => {
    expect(run(`#!/bin/bash\necho boom >&2; exit 1`).wakeAgent).toBe(true);
  });
  it('fails open on output it cannot parse', () => {
    expect(run(`#!/bin/bash\necho 'not json'`).wakeAgent).toBe(true);
  });
});
