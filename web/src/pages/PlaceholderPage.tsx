export function PlaceholderPage({ title }: { title: string }) {
  return (
    <div className="px-4 py-10 sm:px-6 lg:px-9">
      <h1 className="text-[26px] font-semibold">{title}</h1>
      <p className="mt-1 text-muted">Cette section arrive bientôt.</p>
    </div>
  )
}
