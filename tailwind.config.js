/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#f1f5f9",
        surface: "#ffffff",
        sidebar: "#0f1e36",
        sidebarHover: "#182c4d",
        teal: "#0d9488",
        tealBright: "#14b8a6",
        safe: "#15803d",
        threat: "#dc2626",
        approval: "#ea580c",
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "Cascadia Code", "ui-monospace", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
