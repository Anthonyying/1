import { NavLink } from 'react-router'

export function Tabs({ label, links }: { label: string; links: { to: string; label: string }[] }) {
  return (
    <nav aria-label={label} className="flex gap-2">
      {links.map((link) => (
        <NavLink
          key={link.to}
          to={link.to}
          end
          className={({ isActive }) =>
            `rounded border px-3 py-1 text-sm ${isActive ? 'border-accent bg-accent/20 text-ink' : 'border-line text-muted hover:text-ink'}`
          }
        >
          {link.label}
        </NavLink>
      ))}
    </nav>
  )
}
