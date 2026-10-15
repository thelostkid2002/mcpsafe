import { describe, expect, it } from 'vitest';
import { EXIT_ERROR, EXIT_OK, run, type Io } from '../src/cli.js';
import { VERSION } from '../src/version.js';

function capture(): Io & { stdout: string; stderr: string } {
  const io = {
    stdout: '',
    stderr: '',
    out: (s: string) => {
      io.stdout += s;
    },
    err: (s: string) => {
      io.stderr += s;
    },
  };
  return io;
}

describe('cli', () => {
  it('prints the version', () => {
    const io = capture();
    expect(run(['version'], io)).toBe(EXIT_OK);
    expect(io.stdout.trim()).toBe(VERSION);
  });

  it('prints help with no arguments', () => {
    const io = capture();
    expect(run([], io)).toBe(EXIT_OK);
    expect(io.stdout).toContain('Usage:');
  });

  it('returns the error exit code for unknown commands', () => {
    const io = capture();
    expect(run(['frobnicate'], io)).toBe(EXIT_ERROR);
    expect(io.stderr).toContain("Unknown command 'frobnicate'");
  });
});
