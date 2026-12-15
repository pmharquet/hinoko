import { LogOut } from 'lucide-react'
import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useLogout, useUsername } from '../api/auth'
import { TONE_HEX } from '../lib/tones'
import { ProfilePage } from '../pages/ProfilePage'
import { PixelFlame } from './PixelFlame'

/**
 * What a member sees of the hub, whatever the address: its own profile. The
 * rest of the API refuses it, so nothing else is fetched (no servers, no live
 * updates, no workspace settings).
 */
export function MemberShell() {
  const { t } = useTranslation()
  const username = useUsername()
  const logout = useLogout()
  useEffect(() => {
    document.title = 'hinoko'
  }, [])

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-line bg-bg/85 px-4 backdrop-blur-md sm:px-6 lg:px-9">
        <PixelFlame color={TONE_HEX.braise} scale={2} />
        <span className="font-brand text-[20px] leading-none tracking-normal">hinoko</span>
        <div className="flex-1" />
        <span className="min-w-0 truncate font-medium">{username}</span>
        <button
          type="button"
          aria-label={t('shell.signOut')}
          title={t('shell.signOut')}
          disabled={logout.isPending}
          onClick={() => logout.mutate()}
          className="shrink-0 px-2 text-muted transition-colors hover:text-fg"
        >
          <LogOut className="size-4" />
        </button>
      </header>
      <main className="mx-auto max-w-[1220px]">
        <ProfilePage note={t('profile.memberNote')} />
      </main>
    </div>
  )
}
