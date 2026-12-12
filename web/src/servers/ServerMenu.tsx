import { Ellipsis, KeyRound, Pencil, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ServerSummary } from '../api/types'
import { Menu } from '../components/Dropdown'
import { RemoveServerDialog, RenameServerDialog, RotateTokenDialog } from './ServerDialogs'

type Action = 'rename' | 'rotate' | 'remove'

/** The "…" menu of a server: rename it, replace its token, remove it. */
export function ServerMenu({ server, onRemoved, className = '' }: { server: ServerSummary; onRemoved?: () => void; className?: string }) {
  const { t } = useTranslation()
  const [action, setAction] = useState<Action | null>(null)
  const icon = 'size-[14px]'
  const items = [
    { id: 'rename', label: t('servers.rename'), icon: <Pencil className={icon} strokeWidth={1.75} />, onSelect: () => setAction('rename') },
    { id: 'rotate', label: t('servers.rotate'), icon: <KeyRound className={icon} strokeWidth={1.75} />, onSelect: () => setAction('rotate') },
    { id: 'remove', label: t('servers.remove'), icon: <Trash2 className={icon} strokeWidth={1.75} />, onSelect: () => setAction('remove') },
  ]
  const close = () => setAction(null)
  return (
    <>
      <Menu label={t('servers.menu', { name: server.name })} items={items} className={`grid size-8 place-items-center rounded-md border border-line text-muted hover:text-fg ${className}`}>
        <Ellipsis className="size-[15px]" />
      </Menu>
      {action === 'rename' && <RenameServerDialog server={server} onClose={close} />}
      {action === 'rotate' && <RotateTokenDialog server={server} onClose={close} />}
      {action === 'remove' && <RemoveServerDialog server={server} onClose={close} onRemoved={onRemoved} />}
    </>
  )
}
