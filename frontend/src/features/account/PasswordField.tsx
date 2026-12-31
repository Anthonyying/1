export const MIN_PASSWORD = 12

export function PasswordField({
  label,
  hint = '',
  value,
  required = true,
  onChange,
}: {
  label: string
  hint?: string
  value: string
  required?: boolean
  onChange: (value: string) => void
}) {
  return (
    <label className="block">
      {label}
      <input
        type="password"
        className="field mt-1"
        value={value}
        minLength={MIN_PASSWORD}
        maxLength={128}
        required={required}
        autoComplete="new-password"
        onChange={(event) => onChange(event.target.value)}
      />
      <span className="mt-1 block text-muted">
        至少 {MIN_PASSWORD} 個字元。{hint}
      </span>
    </label>
  )
}
