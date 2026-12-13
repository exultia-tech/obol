export type ThemeId = 'obol-dark' | 'paper-light' | 'cobalt' | 'haze' | 'high-contrast';

export interface ThemeMeta {
	id: ThemeId;
	label: string;
	scheme: 'dark' | 'light';
}

export const OBOL_THEMES: ThemeMeta[] = [
	{ id: 'obol-dark', label: 'Obol Dark', scheme: 'dark' },
	{ id: 'paper-light', label: 'Paper Light', scheme: 'light' },
	{ id: 'cobalt', label: 'Cobalt', scheme: 'dark' },
	{ id: 'haze', label: 'Haze', scheme: 'dark' },
	{ id: 'high-contrast', label: 'High Contrast (AA+)', scheme: 'dark' }
];

export function applyTheme(theme: ThemeId): void {
	if (typeof document !== 'undefined') {
		document.documentElement.setAttribute('data-theme', theme);
		localStorage.setItem('obol_theme', theme);
	}
}
