export type Tone = 'ok' | 'veille' | 'encours' | 'surveiller' | 'attention' | 'panne' | 'braise'

/** Same values as the `--color-*` tokens in index.css (the flame filter needs hex). */
export const TONE_HEX: Record<Tone, string> = {
  ok: '#5fd98a',
  veille: '#7fb2ff',
  encours: '#ae82ff',
  surveiller: '#ffd15c',
  attention: '#ff9a2e',
  panne: '#ff5a52',
  braise: '#ff6a1f',
}
