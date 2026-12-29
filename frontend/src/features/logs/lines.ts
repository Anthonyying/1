export const MAX_FILE_BYTES = 10 * 1024 * 1024
export const MAX_LINES = 5_000

/** Pasted text as log lines. Leading spaces stay, because some formats use them. */
export const toLines = (text: string) => text.split(/\r?\n/).filter((line) => line.trim())
