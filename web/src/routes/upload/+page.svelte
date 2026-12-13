<script lang="ts">
	import { apiRequest } from '$lib/api';

	let groupName = $state('');
	let category = $state('datasets');
	let releaseYear = $state('2026');
	let recordLabel = $state('');
	let tags = $state('open-data, research, sha256');
	let media = $state('Mirror');
	let format = $state('Parquet');
	let encoding = $state('Zstd');
	let torrentFile = $state<File | null>(null);
	let logFile = $state<File | null>(null);
	let msg = $state('');
	let err = $state('');

	async function toBase64(file: File): Promise<string> {
		const buf = new Uint8Array(await file.arrayBuffer());
		let bin = '';
		for (const b of buf) bin += String.fromCharCode(b);
		return btoa(bin);
	}

	async function submitUpload(e: SubmitEvent) {
		e.preventDefault();
		err = '';
		msg = '';
		if (!torrentFile) {
			err = 'Please select a .torrent file.';
			return;
		}
		try {
			const torrent_base64 = await toBase64(torrentFile);
			const log_base64 = logFile ? await toBase64(logFile) : null;
			const res = await apiRequest<{ torrent_id: number; infohash: string; log_score: number }>('/api/v1/torrents', {
				method: 'POST',
				body: {
					category,
					group_name: groupName,
					release_year: releaseYear ? Number(releaseYear) : null,
					record_label: recordLabel || undefined,
					tags: tags.split(',').map((t) => t.trim()).filter(Boolean),
					media,
					format,
					encoding,
					torrent_base64,
					log_base64
				}
			});
			msg = `Published archive #${res.torrent_id} (infohash ${res.infohash}, manifest score ${res.log_score}%)`;
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}
</script>

<h1>Publish Archival .torrent</h1>
<p class="muted">Submit public datasets, reproducible software builds, or preservation packages into the catalog.</p>
{#if err}<div class="alert-error" role="alert">{err}</div>{/if}
{#if msg}<div class="alert-ok" role="status">{msg}</div>{/if}

<form class="card" onsubmit={submitUpload}>
	<label for="up-cat">Collection Type</label>
	<select id="up-cat" bind:value={category}>
		<option value="datasets">Research Datasets</option>
		<option value="software">Software &amp; OS Mirrors</option>
		<option value="documents">Public-Domain Documents</option>
		<option value="preservation">Cultural Preservation</option>
		<option value="ebooks">Technical Books &amp; Standards</option>
		<option value="audiobooks">Spoken Archive</option>
		<option value="music">Audio Preservation</option>
	</select>
	<label for="up-tor" style="margin-top: 0.5rem;">.torrent File</label>
	<input id="up-tor" type="file" accept=".torrent" onchange={(e) => (torrentFile = (e.currentTarget as HTMLInputElement).files?.[0] ?? null)} />
	<label for="up-log" style="margin-top: 0.5rem;">Integrity / Verification Log (Optional — evaluated in isolated sandbox)</label>
	<input id="up-log" type="file" accept=".log,.txt" onchange={(e) => (logFile = (e.currentTarget as HTMLInputElement).files?.[0] ?? null)} />
	<label for="up-name" style="margin-top: 0.5rem;">Archive Title</label>
	<input id="up-name" bind:value={groupName} placeholder="e.g., Global Ocean Bathymetry v3" required />
	<label for="up-label" style="margin-top: 0.5rem;">Publisher / Source Institution</label>
	<input id="up-label" bind:value={recordLabel} placeholder="e.g., Open Science Collective" />
	<label for="up-year" style="margin-top: 0.5rem;">Year</label>
	<input id="up-year" type="number" min="1850" max="2100" bind:value={releaseYear} />
	<label for="up-tags" style="margin-top: 0.5rem;">Provenance &amp; Topic Tags (comma separated)</label>
	<input id="up-tags" bind:value={tags} />
	<label for="up-media" style="margin-top: 0.5rem;">Source / Container / Integrity</label>
	<div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.5rem;">
		<input aria-label="Source Medium" bind:value={media} />
		<input aria-label="Format" bind:value={format} />
		<input aria-label="Encoding or Compression" bind:value={encoding} />
	</div>
	<button type="submit" class="btn btn-primary" style="margin-top: 0.75rem;">Publish &amp; Canonicalize</button>
</form>
