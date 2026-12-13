<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import { apiRequest, notifyAuthChanged } from '$lib/api';
	import { formatBytes } from '$lib/validation';

	interface RequestItem {
		id: number;
		creator_id: number;
		category: string;
		title: string;
		release_year: number | null;
		description_bbcode: string;
		bounty_bytes: number;
		filled_torrent_id: number | null;
		created_at: string;
	}

	let requests = $state<RequestItem[]>([]);
	let searchQuery = $state('');
	let title = $state('');
	let category = $state('datasets');
	let description = $state('');
	let bountyMiB = $state(1024);
	let statusMsg = $state('');
	let err = $state('');

	async function loadRequests() {
		err = '';
		try {
			const qs = searchQuery ? `?q=${encodeURIComponent(searchQuery)}` : '';
			requests = await apiRequest<RequestItem[]>(`/api/v1/requests${qs}`);
		} catch (e2) {
			err = `${(e2 as Error).message} — sign in via Account to view or vote on requests.`;
		}
	}

	async function voteRequest(id: number, mib = 256) {
		err = '';
		statusMsg = '';
		try {
			const updated = await apiRequest<RequestItem>(`/api/v1/requests/${id}/vote`, {
				method: 'POST',
				body: { bounty_bytes: mib * 1024 * 1024 }
			});
			requests = requests.map((r) => (r.id === id ? updated : r));
			notifyAuthChanged();
			statusMsg = `Added ${mib} MiB bounty to request #${id}.`;
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}

	async function createReq(e: SubmitEvent) {
		e.preventDefault();
		err = '';
		statusMsg = '';
		try {
			const res = await apiRequest<RequestItem>('/api/v1/requests', {
				method: 'POST',
				body: {
					category,
					title,
					description_bbcode: description,
					bounty_bytes: bountyMiB * 1024 * 1024
				}
			});
			requests = [res, ...requests];
			title = '';
			description = '';
			notifyAuthChanged();
			statusMsg = `Created request #${res.id}.`;
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}

	onMount(() => {
		const initialQ = $page.url.searchParams.get('q') ?? '';
		if (initialQ) searchQuery = initialQ;
		void loadRequests();
	});
</script>

<h1>Archival Mirror Requests &amp; Bandwidth Pledges</h1>
{#if err}<div class="alert-error" role="alert">{err}</div>{/if}
{#if statusMsg}<div class="alert-ok" role="status">{statusMsg}</div>{/if}

<div class="portal-grid">
	<form class="card" onsubmit={createReq}>
		<h2 style="margin-top: 0;">New Mirror Request</h2>
		<label for="req-cat">Collection Type</label>
		<select id="req-cat" bind:value={category}>
			<option value="datasets">Research Datasets</option>
			<option value="software">Software &amp; OS Mirrors</option>
			<option value="documents">Public-Domain Documents</option>
			<option value="preservation">Cultural Preservation</option>
			<option value="ebooks">E-Books &amp; Standards</option>
			<option value="audiobooks">Spoken Archive</option>
		</select>
		<label for="req-title" style="margin-top: 0.5rem;">Archive Title</label>
		<input id="req-title" bind:value={title} required />
		<label for="req-desc" style="margin-top: 0.5rem;">Provenance &amp; Format Notes (Safe BBCode)</label>
		<textarea id="req-desc" rows="3" bind:value={description} required></textarea>
		<label for="req-bounty" style="margin-top: 0.5rem;">Initial Credit Pledge (MiB)</label>
		<input id="req-bounty" type="number" min="100" bind:value={bountyMiB} />
		<button type="submit" class="btn btn-primary" style="margin-top: 0.75rem;">Submit Request</button>
	</form>

	<section class="panel">
		<div class="panel-head">
			<span>Open &amp; Fulfilled Requests ({requests.length})</span>
			<form
				style="display: flex; gap: 0.4rem;"
				onsubmit={(e) => {
					e.preventDefault();
					void loadRequests();
				}}
			>
				<input type="search" aria-label="Filter requests" placeholder="Filter..." bind:value={searchQuery} style="width: 160px; padding: 0.25rem 0.5rem;" />
				<button type="submit" class="btn" style="padding: 0.25rem 0.6rem;">Filter</button>
			</form>
		</div>
		<div class="table-scroll">
			<table>
				<thead>
					<tr>
						<th>Request</th>
						<th>Category</th>
						<th>Bounty</th>
						<th>Status</th>
						<th>Boost</th>
					</tr>
				</thead>
				<tbody>
					{#each requests as r}
						<tr>
							<td>
								<strong>{r.title}</strong> {#if r.release_year}({r.release_year}){/if}
								<div class="muted" style="font-size: 0.82rem;">{r.description_bbcode}</div>
							</td>
							<td><span class="badge">{r.category}</span></td>
							<td><strong>{formatBytes(r.bounty_bytes)}</strong></td>
							<td>{r.filled_torrent_id ? `Filled (#${r.filled_torrent_id})` : 'Open'}</td>
							<td>
								<button type="button" class="btn" onclick={() => voteRequest(r.id, 256)}>+256 MiB</button>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
</div>
