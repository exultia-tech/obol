<script lang="ts">
	import { onMount } from 'svelte';
	import { apiRequest, type PortalSummary } from '$lib/api';
	import { formatBytes } from '$lib/validation';

	let summary = $state<PortalSummary | null>(null);

	onMount(async () => {
		try {
			summary = await apiRequest<PortalSummary>('/api/v1/portal/home');
		} catch {
			// Ignore fetch failure.
		}
	});
</script>

<h1>Most Mirrored Archives &amp; Top Stewards</h1>

<div class="portal-grid">
	<section class="panel">
		<div class="panel-head"><span>Top Stewards</span></div>
		<div class="table-scroll">
			<table>
				<thead>
					<tr><th>Contributor</th><th>Archives</th></tr>
				</thead>
				<tbody>
					{#each summary?.top_uploaders ?? [] as row}
						<tr><td><strong>{row.username}</strong></td><td>{row.uploads}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<section class="panel">
		<div class="panel-head"><span>Most Active Swarms</span></div>
		<div class="table-scroll">
			<table>
				<thead>
					<tr>
						<th>Archive</th>
						<th>Format</th>
						<th>Size</th>
						<th>Manifest</th>
						<th>S / L / Mirrors</th>
					</tr>
				</thead>
				<tbody>
					{#each [...(summary?.recent_releases ?? [])].sort((a, b) => b.seeders + b.snatched - (a.seeders + a.snatched)) as r}
						<tr>
							<td>
								<a href={`/torrents?q=${encodeURIComponent(r.name)}`}><strong>{r.name}</strong></a>
								{#if r.release_year}<span class="muted"> ({r.release_year})</span>{/if}
							</td>
							<td>{r.media} / {r.format}</td>
							<td>{formatBytes(r.size_bytes)}</td>
							<td>{r.log_score ? `${r.log_score}%` : '-'}</td>
							<td>{r.seeders} / {r.leechers} / {r.snatched}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
</div>
