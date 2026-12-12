import { Check, Copy, Download } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CODE } from '../lib/styles'

const ACTION = 'flex items-center gap-[5px] rounded-md px-2 py-[3px] text-[11px] text-muted transition-colors hover:bg-[#23252c] hover:text-fg'

/** A command or a file to copy as is, with a copy button (and a download one for a file). */
export function CodeBlock({ code, label, download }: { code: string; label?: string; download?: string }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(false), 1_500)
    return () => window.clearTimeout(timer)
  }, [copied])

  const copy = () => void navigator.clipboard.writeText(code).then(() => setCopied(true), () => {})
  const save = () => {
    const url = URL.createObjectURL(new Blob([code], { type: 'text/plain' }))
    const a = Object.assign(document.createElement('a'), { href: url, download })
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="relative min-w-0">
      <div className="absolute top-[5px] right-[5px] flex gap-1 rounded-md bg-bg">
        {download && (
          <button type="button" className={ACTION} onClick={save}>
            <Download className="size-[12px]" />
            {t('common.download')}
          </button>
        )}
        <button type="button" className={ACTION} onClick={copy} aria-label={label ? t('common.copyNamed', { name: label }) : undefined}>
          {copied ? <Check className="size-[12px] text-ok" /> : <Copy className="size-[12px]" />}
          <span aria-live="polite">{copied ? t('common.copied') : t('common.copy')}</span>
        </button>
      </div>
      <code className={`${CODE} pt-8`}>{code}</code>
    </div>
  )
}
