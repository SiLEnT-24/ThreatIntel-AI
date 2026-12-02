const c = (v) => `rgb(var(--${v}) / <alpha-value>)`
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: { bg: c('bg'), surface: c('surface'), surface2: c('surface2'), line: c('border'), ink: c('text'), muted: c('muted'),
        brand: c('brand'), accent: c('accent'), cyan: c('cyan'), ok: c('ok'), warn: c('warn'), bad: c('bad') },
      fontFamily: { sans: ['Inter', 'system-ui', 'Segoe UI', 'Roboto', 'sans-serif'], mono: ['JetBrains Mono', 'ui-monospace', 'monospace'] },
      boxShadow: { glow: '0 0 40px -10px rgb(var(--brand) / 0.55)' },
      keyframes: { float: { '0%,100%': { transform: 'translateY(0)' }, '50%': { transform: 'translateY(-8px)' } }, sweep: { to: { transform: 'rotate(360deg)' } }, fade: { from: { opacity: 0, transform: 'translateY(6px)' }, to: { opacity: 1, transform: 'none' } } },
      animation: { float: 'float 6s ease-in-out infinite', sweep: 'sweep 4s linear infinite', fade: 'fade .35s ease both' },
    },
  },
  plugins: [],
}
