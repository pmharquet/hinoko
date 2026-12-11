export function Logo({ className = 'size-6' }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
      <path fill="#FF6A1F" d="M12 2c.6 3.2 4.5 5.3 4.5 10a4.5 4.5 0 0 1-9 0c0-2 .9-3.4 2-4.5.2 1.7 1 2.7 2 3.2C11 8.3 12 5 12 2Z" />
      <path fill="#FFD15C" d="M12 14c.3 1.3 1.8 2 1.8 3.6a1.8 1.8 0 0 1-3.6 0c0-1.2.9-2 1.8-3.6Z" />
    </svg>
  )
}
