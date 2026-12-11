import { useId } from 'react'

/** Native size of `public/fire.gif`. */
const WIDTH = 10
const HEIGHT = 13
/** Lightest grey of the GIF (196/255): mapped to the full tint colour. */
const WHITE_POINT = 196 / 255

function hexToRgb(hex: string): [number, number, number] {
  const n = Number.parseInt(hex.replace('#', ''), 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((c) => c / 255) as [number, number, number]
}

/**
 * The animated pixel-art flame, tinted with any colour.
 *
 * The GIF is greyscale; an SVG colour matrix multiplies its grey by `color`,
 * so the shading survives. `scale` is a whole number so pixels stay crisp.
 */
export function PixelFlame({ color, scale = 1, className }: { color: string; scale?: number; className?: string }) {
  const id = `flame-${useId().replace(/:/g, '')}`
  const [r, g, b] = hexToRgb(color).map((c) => c / WHITE_POINT)
  // Grey input has r = g = b, so reading the red channel is enough.
  const matrix = `${r} 0 0 0 0  ${g} 0 0 0 0  ${b} 0 0 0 0  0 0 0 1 0`

  return (
    <>
      <svg width="0" height="0" className="absolute" aria-hidden="true" focusable="false">
        <filter id={id} colorInterpolationFilters="sRGB">
          <feColorMatrix type="matrix" values={matrix} />
        </filter>
      </svg>
      <img
        src="/fire.gif"
        alt=""
        aria-hidden="true"
        width={WIDTH * scale}
        height={HEIGHT * scale}
        className={`shrink-0 [image-rendering:pixelated] ${className ?? ''}`}
        style={{ filter: `url(#${id})` }}
      />
    </>
  )
}
