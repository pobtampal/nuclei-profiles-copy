/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        wa: {
          bg:       '#0f1117',
          surface:  '#1a1d27',
          surface2: '#22263a',
          border:   '#2e3350',
          accent:   '#4f8ef7',
          accent2:  '#7c5cfc',
          green:    '#3ecf8e',
          yellow:   '#f5a623',
          red:      '#f76f6f',
          muted:    '#7a7f9a',
        },
      },
      fontFamily: {
        mono: ['"SF Mono"', '"Fira Code"', '"Cascadia Code"', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
