export interface ApiEnvelope<T> {
	status: 'ok' | 'error';
	data?: T;
	error?: string;
}

export interface AuthUserMe {
	id: number;
	username: string;
	class_id: number;
	uploaded_bytes: number;
	downloaded_bytes: number;
	bonus_points: number;
	fl_tokens: number;
	donor_rank: number;
}

export interface PortalReleaseItem {
	group_id: number;
	torrent_id: number;
	name: string;
	category: string;
	release_year: number | null;
	record_label: string;
	tags: string[];
	media: string;
	format: string;
	encoding: string;
	size_bytes: number;
	log_score: number;
	seeders: number;
	leechers: number;
	snatched: number;
	freeleech_type: string;
	uploader_username: string;
	created_at: string;
}

export interface ForumThreadSummary {
	id: number;
	forum_id: number;
	forum_name: string;
	author_username: string;
	title: string;
	min_read_rank: number;
	post_count: number;
	created_at: string;
}

export interface PortalPollView {
	thread_id: number;
	question: string;
	answers: string[];
	counts: number[];
}

export interface PortalLeaderboardEntry {
	username: string;
	uploads: number;
}

export interface PortalSummary {
	users_count: number;
	groups_count: number;
	torrents_count: number;
	requests_count: number;
	requests_filled_count: number;
	collages_count: number;
	threads_count: number;
	total_snatches: number;
	active_peers: number;
	recent_releases: PortalReleaseItem[];
	recent_threads: ForumThreadSummary[];
	top_uploaders: PortalLeaderboardEntry[];
	featured_poll: PortalPollView | null;
}

export function notifyAuthChanged(): void {
	if (typeof window !== 'undefined') {
		window.dispatchEvent(new CustomEvent('obol:auth-changed'));
	}
}

let csrfToken = '';

export function setCsrfToken(token: string): void {
	csrfToken = token;
	if (typeof sessionStorage !== 'undefined') {
		sessionStorage.setItem('obol_csrf', token);
	}
}

export function getCsrfToken(): string {
	if (!csrfToken && typeof sessionStorage !== 'undefined') {
		csrfToken = sessionStorage.getItem('obol_csrf') ?? '';
	}
	return csrfToken;
}

export async function apiRequest<T>(
	path: string,
	options: { method?: string; body?: unknown } = {}
): Promise<T> {
	const method = (options.method ?? 'GET').toUpperCase();
	const headers: Record<string, string> = {};
	if (options.body !== undefined) {
		headers['Content-Type'] = 'application/json';
	}
	if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
		const tok = getCsrfToken();
		if (tok) headers['X-CSRF-Token'] = tok;
	}

	const resp = await fetch(path, {
		method,
		credentials: 'include',
		headers,
		body: options.body !== undefined ? JSON.stringify(options.body) : undefined
	});
	const envelope = (await resp.json()) as ApiEnvelope<T>;
	if (!resp.ok || envelope.status !== 'ok') {
		throw new Error(envelope.error ?? `HTTP ${resp.status}`);
	}
	return envelope.data as T;
}
