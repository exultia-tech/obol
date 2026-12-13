<script lang="ts">
	import '../app.css';
	import Navbar from '$lib/components/Navbar.svelte';
	import { applyTheme, type ThemeId } from '$lib/themes';
	import { onMount } from 'svelte';

	let { children } = $props();

	onMount(() => {
		const saved = localStorage.getItem('obol_theme') as ThemeId | null;
		if (saved) applyTheme(saved);
	});
</script>

<a class="skip-link" href="#main">Skip to main content</a>
<Navbar />
<main id="main" class="container">
	{@render children()}
</main>
<footer class="container" style="color: var(--text-muted); font-size: 0.85rem;">
	<p>
		Obol — Federated .torrent Dataset Distribution, Software Mirroring &amp; Digital Preservation Archive (Rust + PostgreSQL 18).
		Intended strictly for verifiable research datasets, open-source artifacts, public-domain works, and authorized mirrors.
	</p>
</footer>
