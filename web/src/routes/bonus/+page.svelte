<script lang="ts">
	import { onMount } from 'svelte';
	import { apiRequest, notifyAuthChanged } from '$lib/api';

	interface BonusItem {
		id: number;
		slug: string;
		label: string;
		cost_points: number;
	}

	let items = $state<BonusItem[]>([]);
	let msg = $state('');
	let err = $state('');

	async function loadItems() {
		err = '';
		try {
			items = await apiRequest<BonusItem[]>('/api/v1/bonus/items');
		} catch (e2) {
			err = `${(e2 as Error).message} — sign in via Account to redeem Obols.`;
		}
	}

	async function buy(slug: string) {
		err = '';
		msg = '';
		try {
			const res = await apiRequest<{ bonus_points: number; fl_tokens: number }>('/api/v1/bonus/purchase', {
				method: 'POST',
				body: { slug }
			});
			notifyAuthChanged();
			msg = `Purchased! Remaining Obols: ${res.bonus_points}, FL Tokens: ${res.fl_tokens}`;
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}

	onMount(() => {
		void loadItems();
	});
</script>

<h1>Stewardship Credits &amp; Bandwidth Grants</h1>
<p class="muted">Convert earned seeding credits (Obols) into sponsored bandwidth grant tokens or contributor invites.</p>
{#if err}<div class="alert-error" role="alert">{err}</div>{/if}
{#if msg}<div class="alert-ok" role="status">{msg}</div>{/if}

{#each items as item}
	<div class="card" style="display: flex; justify-content: space-between; align-items: center;">
		<div>
			<strong>{item.label}</strong>
			<div style="color: var(--text-muted);">{item.cost_points} Obols</div>
		</div>
		<button type="button" class="btn btn-primary" onclick={() => buy(item.slug)}>Purchase</button>
	</div>
{/each}
