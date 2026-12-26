# NetFusion local HSL adapter

Independent, dependency-free implementation of the standard CSS Color 4 HSL to sRGB
conversion for the existing @react-pdf stylesheet call contract, returning #rrggbb.
It is NetFusion project code, not the published npm hsl-to-hex package. Both
stylesheet versions call the same three numeric components; alpha is handled by
the downstream stylesheet. Reference: https://www.w3.org/TR/css-color-4/#hsl-to-rgb
