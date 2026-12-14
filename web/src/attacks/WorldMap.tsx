import land from 'world-atlas/land-110m.json'
import type { AttackCountry } from '../api/types'
import { TONE_HEX } from '../lib/tones'

/**
 * The world map of the attacks page, in its own chunk: the land of Natural
 * Earth (world-atlas, 1:110m) in an equirectangular projection, from 84° N
 * to 58° S, Antarctica left out. Two units per degree.
 */
const NORTH = 84
const SOUTH = -58
const SCALE = 2
const WIDTH = 360 * SCALE
const HEIGHT = (NORTH - SOUTH) * SCALE

const projectX = (longitude: number) => (longitude + 180) * SCALE
const projectY = (latitude: number) => (NORTH - latitude) * SCALE

/** The part of a TopoJSON topology the map reads. */
interface Topology {
  transform: { scale: number[]; translate: number[] }
  arcs: number[][][]
  objects: { land: { geometries: { type: string; arcs?: unknown }[] } }
}

/** The land as one SVG path: the topology's arcs decoded, then joined into rings. */
function landPath(topology: Topology): string {
  const [sx, sy] = topology.transform.scale
  const [tx, ty] = topology.transform.translate
  // Each arc's points are quantized, and each is the difference from the one before.
  const arcs = topology.arcs.map((arc) => {
    let qx = 0
    let qy = 0
    return arc.map(([dx, dy]) => {
      qx += dx
      qy += dy
      return [qx * sx + tx, qy * sy + ty]
    })
  })
  const draw = (points: number[][]) => {
    let path = ''
    let last = ''
    for (const [longitude, latitude] of points) {
      const point = `${projectX(longitude).toFixed(1)},${projectY(latitude).toFixed(1)}`
      if (point !== last) path += `${path ? 'L' : 'M'}${point}`
      last = point
    }
    return `${path}Z`
  }
  // A ring lists its arcs; `~i` is arc `i` backwards. Arcs share their ends.
  const ring = (indexes: number[]) => {
    const points = indexes.flatMap((index, n) => {
      const arc = index >= 0 ? arcs[index] : [...arcs[~index]].reverse()
      return n === 0 ? arc : arc.slice(1)
    })
    // A ring cut at the antimeridian jumps from one edge of the map to the
    // other: drawn as is, the jump crosses the whole map. Each part between
    // two jumps is drawn apart instead, the last one joined to the first.
    const parts: number[][][] = [[]]
    points.forEach((point, i) => {
      if (i > 0 && Math.abs(point[0] - points[i - 1][0]) > 180) parts.push([])
      parts[parts.length - 1].push(point)
    })
    if (parts.length > 1) parts[0] = [...parts.pop()!, ...parts[0]]
    return parts.map(draw).join('')
  }
  return topology.objects.land.geometries
    .flatMap((g) => (g.type === 'Polygon' ? [g.arcs as number[][]] : g.type === 'MultiPolygon' ? (g.arcs as number[][][]) : []))
    .flatMap((polygon) => polygon.map(ring))
    .join('')
}

const LAND = landPath(land as Topology)

/** The countries the attempts come from, as bubbles sized by their attempts. */
export default function WorldMap({ countries, label, describe }: { countries: AttackCountry[]; label: string; describe: (country: AttackCountry) => string }) {
  const placed = countries.filter((c) => c.latitude !== null && c.longitude !== null)
  const max = Math.max(1, ...placed.map((c) => c.count))
  return (
    <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} role="img" aria-label={label} className="block h-auto w-full">
      <path d={LAND} fill="#221d27" stroke="#3b3341" strokeWidth={0.6} strokeLinejoin="round" />
      {/* The largest first, so the small ones stay on top and can be pointed at. */}
      {[...placed]
        .sort((a, b) => b.count - a.count)
        .map((c) => (
          <circle
            key={c.code}
            cx={projectX(c.longitude!)}
            cy={projectY(c.latitude!)}
            r={2.5 + 12 * Math.sqrt(c.count / max)}
            fill={TONE_HEX.braise}
            fillOpacity={0.3}
            stroke={TONE_HEX.braise}
            strokeWidth={0.8}
          >
            <title>{describe(c)}</title>
          </circle>
        ))}
    </svg>
  )
}
