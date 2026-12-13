<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { apiRequest, notifyAuthChanged, setCsrfToken, type AuthUserMe } from '$lib/api';
	import { applyTheme, OBOL_THEMES, type ThemeId } from '$lib/themes';
	import { formatBytes } from '$lib/validation';

	let menuOpen = $state(false);
	let currentTheme = $state<ThemeId>('obol-dark');
	let viewer = $state<AuthUserMe | null>(null);
	let qTorrent = $state('');
	let qRequest = $state('');
	let qForum = $state('');

	async function loadViewer() {
		try {
			viewer = await apiRequest<AuthUserMe>('/api/v1/auth/me');
		} catch {
			viewer = null;
		}
	}

	async function doLogout() {
		try {
			await apiRequest('/api/v1/auth/logout', { method: 'POST', body: {} });
		} catch {
			// Ignore logout errors when session already expired.
		}
		setCsrfToken('');
		viewer = null;
		notifyAuthChanged();
	}

	function handleThemeChange(event: Event) {
		const select = event.currentTarget as HTMLSelectElement;
		const id = select.value as ThemeId;
		currentTheme = id;
		applyTheme(id);
	}

	function formatRatio(up: number, down: number): string {
		if (down <= 0) return up > 0 ? '∞' : '1.00';
		return (up / down).toFixed(2);
	}

	onMount(() => {
		const saved = localStorage.getItem('obol_theme') as ThemeId | null;
		if (saved) currentTheme = saved;
		void loadViewer();
		const handler = () => {
			void loadViewer();
		};
		window.addEventListener('obol:auth-changed', handler);
		return () => window.removeEventListener('obol:auth-changed', handler);
	});
</script>

<header class="navbar">
	<div class="userinfo-strip">
		<div class="container userinfo-inner">
			<div class="userinfo-left">
				<a href="/" class="brand" aria-label="Obol Archive Home">OBOL</a>
				{#if viewer}
					<span class="badge">{viewer.username}</span>
					<span>Up: <strong>{formatBytes(viewer.uploaded_bytes)}</strong></span>
					<span>Down: <strong>{formatBytes(viewer.downloaded_bytes)}</strong></span>
					<span>Share Ratio: <strong>{formatRatio(viewer.uploaded_bytes, viewer.downloaded_bytes)}</strong></span>
					<a href="/bonus">Credits: <strong>{Math.round(viewer.bonus_points).toLocaleString()}</strong></a>
					<a href="/bonus">Grants: <strong>{viewer.fl_tokens}</strong></a>
				{:else}
					<span class="muted">Read-only preview —</span>
					<a href="/login"><strong>Sign In / Register</strong></a>
					<span class="muted">for .torrent downloads &amp; mirror controls</span>
				{/if}
			</div>

			<div class="userinfo-right">
				{#if viewer}
					<a href="/upload">Publish .torrent</a>
					<a href="/privacy">Data Privacy</a>
					<button type="button" class="link-btn" onclick={doLogout}>Logout</button>
				{/if}
				<label class="theme-picker">
					<span class="sr-only">Theme</span>
					<select aria-label="Color theme" value={currentTheme} onchange={handleThemeChange}>
						{#each OBOL_THEMES as theme}
							<option value={theme.id}>{theme.label}</option>
						{/each}
					</select>
				</label>
				<button
					type="button"
					class="btn nav-toggle"
					aria-expanded={menuOpen}
					aria-controls="primary-nav"
					onclick={() => (menuOpen = !menuOpen)}
				>
					Menu
				</button>
			</div>
		</div>
	</div>

	<div class="container nav-menu-wrap">
		<nav id="primary-nav" class:open={menuOpen} aria-label="Primary navigation">
			<a href="/">Home</a>
			<a href="/torrents">Archives</a>
			<a href="/collections">Collections</a>
			<a href="/requests">Requests</a>
			<a href="/forums">Discussions</a>
			<a href="/bonus">Credits</a>
			<a href="/top10">Most Mirrored</a>
			<a href="/wiki">Charter</a>
			<a href="/upload">Publish</a>
			<a href="/privacy">Privacy</a>
			<a href="/login">Account</a>
		</nav>

		<div class="alert-bar">
			<a href="/#news">Notice: Obol 0.1 Federated .torrent Preservation Engine Live</a>
			<span>·</span>
			<a href="/privacy">Institutional Data Minimization &amp; Encrypted Vault Active</a>
			<span>·</span>
			<a href="/wiki">Provenance &amp; Mirror Charter</a>
		</div>

		<div class="multi-search">
			<form
				onsubmit={(e) => {
					e.preventDefault();
					void goto(`/torrents?q=${encodeURIComponent(qTorrent)}`);
				}}
			>
				<input type="search" aria-label="Search Archives" placeholder="Search Datasets &amp; Archives..." bind:value={qTorrent} />
			</form>
			<form
				onsubmit={(e) => {
					e.preventDefault();
					void goto(`/requests?q=${encodeURIComponent(qRequest)}`);
				}}
			>
				<input type="search" aria-label="Search Requests" placeholder="Search Mirror Requests..." bind:value={qRequest} />
			</form>
			<form
				onsubmit={(e) => {
					e.preventDefault();
					void goto(`/forums?q=${encodeURIComponent(qForum)}`);
				}}
			>
				<input type="search" aria-label="Search Discussions" placeholder="Browse Discussions..." bind:value={qForum} />
			</form>
		</div>
	</div>
</header>

<style>
	.navbar {
		background: var(--bg-surface);
		border-bottom: 1px solid var(--border-subtle);
	}
	.userinfo-strip {
		background: var(--bg-elevated);
		border-bottom: 1px solid var(--border-subtle);
		font-size: 0.85rem;
	}
	.userinfo-inner {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.6rem;
		padding-top: 0.45rem;
		padding-bottom: 0.45rem;
	}
	.userinfo-left,
	.userinfo-right {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.7rem;
	}
	.brand {
		font-weight: 800;
		letter-spacing: 0.12em;
		font-size: 1.05rem;
	}
	.nav-menu-wrap {
		padding-top: 0.55rem;
		padding-bottom: 0.65rem;
		display: grid;
		gap: 0.55rem;
	}
	nav {
		display: none;
		flex-wrap: wrap;
		gap: 0.85rem;
		font-weight: 600;
		font-size: 0.92rem;
	}
	nav.open {
		display: flex;
	}
	.alert-bar {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		justify-content: center;
		padding: 0.3rem 0.6rem;
		border-radius: 5px;
		background: var(--bg-canvas);
		border: 1px solid var(--border-subtle);
		font-size: 0.8rem;
	}
	.multi-search {
		display: grid;
		gap: 0.45rem;
		grid-template-columns: 1fr;
	}
	.multi-search input {
		padding: 0.35rem 0.55rem;
		font-size: 0.85rem;
	}
	.link-btn {
		background: none;
		border: none;
		padding: 0;
		font: inherit;
		color: var(--accent);
		cursor: pointer;
	}
	.theme-picker select {
		width: auto;
		padding: 0.2rem 0.45rem;
		font-size: 0.82rem;
	}
	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip: rect(0, 0, 0, 0);
	}
	@media (min-width: 768px) {
		.nav-toggle {
			display: none;
		}
		nav {
			display: flex;
			align-items: center;
		}
		.multi-search {
			grid-template-columns: repeat(3, minmax(0, 1fr));
		}
	}
</style>
