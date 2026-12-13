/**
 * Escapes regex metacharacters before building RegExp from user filter text.
 */
export function escapeRegExp(input: string): string {
	return input.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function safeFuzzyMatch(candidate: string, query: string): boolean {
	const trimmed = query.trim();
	if (!trimmed) return true;
	const rx = new RegExp(escapeRegExp(trimmed), 'i');
	return rx.test(candidate);
}

/**
 * Cryptographically secure token/password generator backed by Web Crypto.
 */
export function generateSecurePassword(length = 24): string {
	const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_';
	const random = new Uint32Array(length);
	globalThis.crypto.getRandomValues(random);
	let out = '';
	for (let i = 0; i < length; i++) {
		out += alphabet[random[i] % alphabet.length];
	}
	return out;
}

export function formatBytes(bytes: number): string {
	if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
	return `${(bytes / 1024 ** idx).toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}
