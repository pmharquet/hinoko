import type { ReactNode } from 'react'

export function Panel({ className = '', children, ...rest }: { className?: string; children: ReactNode } & React.HTMLAttributes<HTMLElement>) {
  return (
    <section className={`overflow-clip rounded-lg border border-line bg-panel ${className}`} {...rest}>
      {children}
    </section>
  )
}
