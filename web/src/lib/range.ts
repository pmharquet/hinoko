/** Whether a field holds a whole number within the bounds. */
export const inRange = (value: string, { min, max }: { min: number; max: number }) => {
  const n = Number(value)
  return value.trim() !== '' && Number.isInteger(n) && n >= min && n <= max
}
