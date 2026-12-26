'use strict';
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const root = path.resolve(__dirname, '..');
const vendor = path.join(__dirname, 'netfusion-report-runtime');
const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8')).packages;
if (ts.version !== lock['node_modules/typescript'].version) {
  throw new Error('Report runtime compiler differs from the dependency lock');
}
const input = fs.readFileSync(path.join(root, 'src/lib/pdf/reportTemplate.tsx'), 'utf8').replace(/\r\n/g, '\n');
const result = ts.transpileModule(input, {
  fileName: 'reportTemplate.tsx',
  reportDiagnostics: true,
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
    jsx: ts.JsxEmit.React,
    esModuleInterop: true,
    newLine: ts.NewLineKind.LineFeed,
  },
});
if (result.diagnostics.some(d => d.category === ts.DiagnosticCategory.Error)) {
  throw new Error('Report runtime source compilation failed');
}
const output = Buffer.from(result.outputText, 'utf8');
const generated = path.join(vendor, 'reportTemplate.cjs');
if (process.argv[2] === '--write') {
  fs.writeFileSync(generated, output);
  console.log('Generated reportTemplate.cjs from the exact TypeScript source');
} else {
  if (!Buffer.from(fs.readFileSync(generated, 'utf8').replace(/\r\n/g, '\n'), 'utf8').equals(output)) {
    throw new Error('Report runtime generated code differs from the exact editable source');
  }
  const installed = path.join(root, 'node_modules/netfusion-report-runtime');
  if (fs.lstatSync(installed).isSymbolicLink()) throw new Error('Redirected report runtime refused');
  for (const name of ['LICENSE','README.md','index.cjs','index.d.ts','package.json','reportTemplate.cjs']) {
    const expected = Buffer.from(fs.readFileSync(path.join(vendor, name), 'utf8').replace(/\r\n/g, '\n'), 'utf8');
    if (!fs.readFileSync(path.join(installed, name)).equals(expected)) {
      throw new Error('Installed report runtime source bytes differ: ' + name);
    }
  }
  console.log('Verified external React 18 PDF runtime against exact editable report source');
}
