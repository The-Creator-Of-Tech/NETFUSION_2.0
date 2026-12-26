'use strict';

// Independent implementation of the CSS Color 4 HSL color conversion.
// The stylesheet calls this with hue degrees and saturation/lightness percentages.
// Its return value is a six-digit, #-prefixed sRGB color; alpha is handled upstream.
module.exports = function netfusionHslColor(hueDegrees, saturationPercent, lightnessPercent) {
  if (![hueDegrees, saturationPercent, lightnessPercent].every(Number.isFinite)) {
    throw new TypeError('HSL components must be finite numbers');
  }
  const hue = ((hueDegrees % 360) + 360) % 360;
  const saturation = Math.max(0, Math.min(100, saturationPercent)) / 100;
  const lightness = Math.max(0, Math.min(100, lightnessPercent)) / 100;
  const chroma = (1 - Math.abs(2 * lightness - 1)) * saturation;
  const sector = hue / 60;
  const secondary = chroma * (1 - Math.abs(sector % 2 - 1));
  const offset = lightness - chroma / 2;
  const rgb = [[chroma, secondary, 0], [secondary, chroma, 0], [0, chroma, secondary],
    [0, secondary, chroma], [secondary, 0, chroma], [chroma, 0, secondary]][Math.floor(sector)];
  return '#' + rgb.map(channel => Math.round(255 * (channel + offset))
    .toString(16).padStart(2, '0')).join('');
};
