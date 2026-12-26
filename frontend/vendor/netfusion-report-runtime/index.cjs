'use strict';

// This package is explicitly external to Next's App Router server compiler.
// Both the root element and every nested element in the separately compiled
// template must be created by React-PDF's React 18 peer, never Next's React.
const { createRequire } = require('node:module');
const rendererPath = require.resolve('@react-pdf/renderer');
const rendererRequire = createRequire(rendererPath);
const React = require('react');
if (React.version !== '18.3.1' || rendererRequire('react') !== React) {
  throw new Error('NetFusion PDF runtime React peer mismatch');
}
const { renderToBuffer } = require(rendererPath);
const { ReportDocument } = require('./reportTemplate.cjs');

async function renderReport(data) {
  return renderToBuffer(React.createElement(ReportDocument, { data }));
}
module.exports = { renderReport };
