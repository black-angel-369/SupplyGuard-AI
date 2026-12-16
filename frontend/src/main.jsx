import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
// Phase 8 design tokens (dark default, light via data-theme or
// prefers-color-scheme), loaded before the app's own stylesheets.
import './styles/tokens.css'
import App from './App.jsx'
import { AuthProvider } from './auth/AuthContext'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <AuthProvider>
      <App />
    </AuthProvider>
  </StrictMode>,
)
