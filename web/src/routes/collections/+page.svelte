<script lang="ts">
	import { onMount } from 'svelte';
	import { apiRequest } from '$lib/api';

	interface CollageItem {
		id: number;
		owner_id: number;
		category: string;
		name: string;
		description_bbcode: string;
		group_ids: number[];
		created_at: string;
	}

	let collages = $state<CollageItem[]>([]);
	let name = $state('');
	let category = $state('research');
	let description = $state('');
	let msg = $state('');
	let err = $state('');

	async function loadCollages() {
		err = '';
		try {
			collages = await apiRequest<CollageItem[]>('/api/v1/collages');
		} catch (e2) {
			err = `${(e2 as Error).message} — sign in via Account to view or create collections.`;
		}
	}

	async function createCollage(e: SubmitEvent) {
		e.preventDefault();
		err = '';
		msg = '';
		try {
			const res = await apiRequest<CollageItem>('/api/v1/collages', {
				method: 'POST',
				body: { category, name, description_bbcode: description }
			});
			collages = [res, ...collages];
			name = '';
			description = '';
			msg = `Created collection #${res.id}.`;
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}

	onMount(() => {
		void loadCollages();
	});
</script>

<h1>Curated Collections</h1>
{#if err}<div class="alert-error" role="alert">{err}</div>{/if}
{#if msg}<div class="alert-ok" role="status">{msg}</div>{/if}

<div class="portal-grid">
	<form class="card" onsubmit={createCollage}>
		<h2 style="margin-top: 0;">New Collection</h2>
		<label for="col-cat">Type</label>
		<select id="col-cat" bind:value={category}>
			<option value="research">Research &amp; Telemetry</option>
			<option value="software">Software &amp; Reproducible Builds</option>
			<option value="heritage">Cultural Heritage</option>
			<option value="curated">Steward Curated</option>
		</select>
		<label for="col-name" style="margin-top: 0.5rem;">Name</label>
		<input id="col-name" bind:value={name} required />
		<label for="col-desc" style="margin-top: 0.5rem;">Description</label>
		<textarea id="col-desc" rows="4" bind:value={description} required></textarea>
		<button type="submit" class="btn btn-primary" style="margin-top: 0.75rem;">Create Collection</button>
	</form>

	<section class="panel">
		<div class="panel-head"><span>Collections ({collages.length})</span></div>
		<div class="panel-body" style="display: grid; gap: 0.75rem;">
			{#if collages.length === 0 && !err}
				<p class="muted" style="margin: 0;">No collections found yet.</p>
			{/if}
			{#each collages as col}
				<article class="card" style="margin-bottom: 0; background: var(--bg-canvas);">
					<div style="display: flex; justify-content: space-between; align-items: baseline;">
						<strong>{col.name}</strong>
						<span class="badge">{col.category} · {col.group_ids.length} groups</span>
					</div>
					<p class="muted" style="margin: 0.4rem 0 0; font-size: 0.88rem;">{col.description_bbcode}</p>
				</article>
			{/each}
		</div>
	</section>
</div>
