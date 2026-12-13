<script lang="ts">
	import { apiRequest } from '$lib/api';

	interface IpEntry {
		id: number;
		ip: string;
		seen_at: string;
		expires_at: string;
	}

	let ipHistory = $state<IpEntry[]>([]);
	let targetType = $state('ip');
	let reason = $state('');
	let status = $state('');
	let err = $state('');

	async function loadPrivacyData() {
		err = '';
		try {
			const res = await apiRequest<{ ip_history: IpEntry[] }>('/api/v1/privacy/me');
			ipHistory = res.ip_history;
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}

	async function submitExpunge(e: SubmitEvent) {
		e.preventDefault();
		err = '';
		status = '';
		try {
			const res = await apiRequest<{ id: number }>('/api/v1/privacy/expunge', {
				method: 'POST',
				body: { target_type: targetType, reason }
			});
			status = `Expunge request #${res.id} submitted for staff review.`;
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}
</script>

<h1>Data Minimization &amp; Privacy Transparency Portal</h1>
<p style="color: var(--text-muted);">
	Contributor PII is encrypted at rest under a RAM-only DB_KEY (AES-256-GCM) and expires automatically per institutional retention TTL policies.
</p>

{#if err}<div class="alert-error" role="alert">{err}</div>{/if}
{#if status}<div class="alert-ok" role="status">{status}</div>{/if}

<div class="card">
	<button type="button" class="btn" onclick={loadPrivacyData}>Inspect My Stored IP History</button>
	{#if ipHistory.length > 0}
		<div class="table-scroll" style="margin-top: 0.75rem;">
			<table>
				<thead><tr><th>IP Address</th><th>Recorded</th><th>Auto-Purge At</th></tr></thead>
				<tbody>
					{#each ipHistory as row}
						<tr><td>{row.ip}</td><td>{row.seen_at}</td><td>{row.expires_at}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>

<form class="card" onsubmit={submitExpunge}>
	<h2>Request Data Expunge</h2>
	<label for="exp-type">Data Category</label>
	<select id="exp-type" bind:value={targetType}>
		<option value="ip">IP History</option>
		<option value="email">Email History</option>
		<option value="download_history">Download History</option>
		<option value="all_pii">All Expungeable PII</option>
	</select>
	<label for="exp-reason">Reason</label>
	<input id="exp-reason" bind:value={reason} placeholder="Optional explanation" />
	<button type="submit" class="btn btn-danger" style="margin-top: 0.75rem;">Submit Expunge Request</button>
</form>
