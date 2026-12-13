const c = (v) => `rgb(var(--${v}) / <alpha-value>)`
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: { bg: c('bg'), surface: c('surface'), surface2: c('surface2'), line: c('border'), ink: c('text'), muted: c('muted'),
        brand: c('brand'), accent: c('accent'), cyan: c('cyan'), ok: c('ok'), warn: c('warn'), bad: c('bad') },
      fontFamily: { sans: ['"IBM Plex Sans"', 'system-ui', 'Segoe UI', 'sans-serif'], mono: ['"IBM Plex Mono"', 'ui-monospace', 'monospace'] },
      boxShadow: { card: '0 12px 32px rgb(0 0 0 / 0.16), 0 1px 0 rgb(var(--border) / 0.45) inset' },
      keyframes: { fade: { from: { opacity: 0, transform: 'translateY(6px)' }, to: { opacity: 1, transform: 'none' } }, rise: { from: { opacity: 0, transform: 'translateY(14px)' }, to: { opacity: 1, transform: 'none' } } },
      animation: { fade: 'fade .35s ease both', rise: 'rise .5s cubic-bezier(.2,.7,.2,1) both' },
    },
  },
  plugins: [],
}
