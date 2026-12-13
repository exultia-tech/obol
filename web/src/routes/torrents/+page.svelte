<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import { apiRequest, notifyAuthChanged } from '$lib/api';
	import { formatBytes } from '$lib/validation';

	interface TorrentItem {
		id: number;
		media: string;
		format: string;
		encoding: string;
		size_bytes: number;
		has_log: boolean;
		log_score: number;
		seeders: number;
		leechers: number;
		snatched: number;
	}

	interface GroupResult {
		id: number;
		name: string;
		category: string;
		release_year: number | null;
		tags: string[];
		torrents: TorrentItem[];
	}

	let query = $state('');
	let category = $state('');
	let groups = $state<GroupResult[]>([]);
	let errorMsg = $state('');
	let statusMsg = $state('');
	let loading = $state(false);

	async function loadCatalog() {
		loading = true;
		errorMsg = '';
		try {
			const params = new URLSearchParams();
			if (query) params.set('q', query);
			if (category) params.set('category', category);
			groups = await apiRequest<GroupResult[]>(`/api/v1/torrents?${params.toString()}`);
		} catch (err) {
			errorMsg = `${(err as Error).message} — sign in via Account to search and download torrents.`;
		} finally {
			loading = false;
		}
	}

	async function spendToken(torrentId: number) {
		errorMsg = '';
		statusMsg = '';
		try {
			await apiRequest(`/api/v1/torrents/${torrentId}/fl-token`, { method: 'POST', body: {} });
			notifyAuthChanged();
			statusMsg = `Bandwidth grant activated on torrent #${torrentId}`;
		} catch (err) {
			errorMsg = (err as Error).message;
		}
	}

	onMount(() => {
		const initialQ = $page.url.searchParams.get('q') ?? '';
		if (initialQ) query = initialQ;
		void loadCatalog();
	});
</script>

<h1>Browse Archives</h1>

<form
	class="card search-bar"
	onsubmit={(e) => {
		e.preventDefault();
		void loadCatalog();
	}}
>
	<div>
		<label for="search-q">Query</label>
		<input id="search-q" type="search" bind:value={query} placeholder="Dataset, title, publisher, or tag" />
	</div>
	<div>
		<label for="search-cat">Collection Type</label>
		<select id="search-cat" bind:value={category}>
			<option value="">All Collections</option>
			<option value="datasets">Research Datasets</option>
			<option value="software">Software &amp; OS Mirrors</option>
			<option value="documents">Public-Domain Documents</option>
			<option value="preservation">Cultural Preservation</option>
			<option value="ebooks">E-Books &amp; Technical Texts</option>
			<option value="applications">Applications</option>
			<option value="audiobooks">Spoken &amp; Audiobooks</option>
			<option value="music">Audio Archives</option>
		</select>
	</div>
	<div style="align-self: end;">
		<button type="submit" class="btn btn-primary" disabled={loading}>
			{loading ? 'Searching...' : 'Search'}
		</button>
	</div>
</form>

{#if errorMsg}<div class="alert-error" role="alert">{errorMsg}</div>{/if}
{#if statusMsg}<div class="alert-ok" role="status">{statusMsg}</div>{/if}

{#if groups.length === 0 && !loading && !errorMsg}
	<div class="card muted">No matching releases found.</div>
{/if}

{#each groups as group}
	<section class="card">
		<h2 style="margin-top: 0;">{group.name} {#if group.release_year}({group.release_year}){/if}</h2>
		<p class="tag-row" style="margin: 0 0 0.75rem;">
			<span class="badge">{group.category}</span>
			{#each group.tags as tag}
				<span class="badge">{tag}</span>
			{/each}
		</p>
		<div class="table-scroll">
			<table>
				<thead>
					<tr>
						<th>Edition / Format</th>
						<th>Size</th>
						<th>Log</th>
						<th>S / L / Sn</th>
						<th>Actions</th>
					</tr>
				</thead>
				<tbody>
					{#each group.torrents as t}
						<tr>
							<td>
								<strong>{t.media}</strong> / {t.format} ({t.encoding})
							</td>
							<td>{formatBytes(t.size_bytes)}</td>
							<td>{t.has_log ? `${t.log_score}%` : '-'}</td>
							<td>{t.seeders} / {t.leechers} / {t.snatched}</td>
							<td style="display: flex; flex-wrap: wrap; gap: 0.4rem;">
								<a class="btn" href={`/api/v1/torrents/${t.id}/download`}>Download .torrent</a>
								<button type="button" class="btn" onclick={() => spendToken(t.id)}>Apply Grant</button>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/each}

<style>
	.search-bar {
		display: grid;
		gap: 0.75rem;
		grid-template-columns: 1fr;
	}
	@media (min-width: 768px) {
		.search-bar {
			grid-template-columns: 2fr 1fr auto;
		}
	}
</style>
