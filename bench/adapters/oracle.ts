import { pathToFileURL } from 'node:url';
import { CLASSES, INPUTS } from '../classes.js';
import type { Adapter } from './types.js';

// Reports exactly the labelled sinks. Checks the harness and scorer end to end: it must score 1.0 / 1.0.
export const oracle: Adapter = {
  name: 'oracle',
  sanityOnly: true,
  coverage: { inputs: INPUTS, classes: CLASSES, basis: 'reports every label' },
  version: () => Promise.resolve('labels'),
  scan: (c) =>
    Promise.resolve({
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'oracle' } },
          results: c.meta.labels.map((l) => ({
            ruleId: l.class,
            message: { text: `${l.tool}: ${l.source.param} reaches sink` },
            properties: { cwe: l.cwe },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: pathToFileURL(`${c.serverDir}/${l.sink.file}`).href },
                  region: { startLine: l.sink.line },
                },
              },
            ],
          })),
        },
      ],
    }),
};
