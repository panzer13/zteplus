export type HomeScreenPlatform = 'ios' | 'android' | 'desktop'

export interface InstallPromptEvent extends Event {
  prompt(): Promise<void>
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>
}

export function isStandaloneDisplay(
  win: Pick<Window, 'matchMedia'> | undefined = typeof window !== 'undefined' ? window : undefined,
  nav: { standalone?: boolean } | undefined = typeof navigator !== 'undefined'
    ? (navigator as Navigator & { standalone?: boolean })
    : undefined,
): boolean {
  if (nav?.standalone === true) return true
  try {
    return !!win?.matchMedia?.('(display-mode: standalone)').matches
  } catch {
    return false
  }
}

export function detectHomeScreenPlatform(
  userAgent = typeof navigator !== 'undefined' ? navigator.userAgent : '',
  maxTouchPoints = typeof navigator !== 'undefined' ? navigator.maxTouchPoints || 0 : 0,
): HomeScreenPlatform {
  const ua = String(userAgent || '')
  if (/iPhone|iPad|iPod/i.test(ua) || (/Macintosh/i.test(ua) && maxTouchPoints > 1)) return 'ios'
  if (/Android|HarmonyOS|OpenHarmony/i.test(ua)) return 'android'
  return 'desktop'
}

export function homeScreenHint(platform: HomeScreenPlatform): string {
  if (platform === 'ios') {
    return '在 Safari 点底部分享按钮 →「添加到主屏幕」，即可独立全屏打开，无需安装 App 且永不掉签。'
  }
  if (platform === 'android') {
    return '点浏览器右上角菜单 →「添加到主屏幕」或「安装应用」，即可独立全屏打开，无需额外安装 App。'
  }
  return '在浏览器地址栏或菜单选择「安装应用 / 添加到程序坞」，即可作为独立窗口打开控制台。'
}
