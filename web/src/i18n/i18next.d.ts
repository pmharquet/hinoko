import 'i18next'
import type en from '../locales/en.json'

// Keys are typed from the English messages: an unknown key fails `tsc`.
declare module 'i18next' {
  interface CustomTypeOptions {
    defaultNS: 'translation'
    resources: { translation: typeof en }
  }
}
