<script lang="ts">
	import { WIKI_SECTIONS } from '$lib/portal_data';
</script>

<h1>Archival Charter &amp; Documentation</h1>
<p class="muted">Permissible archive policy, checksum standards, and Obol data-minimization architecture.</p>

{#each WIKI_SECTIONS as section}
	<section class="panel">
		<div class="panel-head"><span>{section.title}</span></div>
		<div class="panel-body">
			<ul style="margin: 0; padding-left: 1.25rem; display: grid; gap: 0.45rem;">
				{#each section.items as item}
					<li>{item}</li>
				{/each}
			</ul>
		</div>
	</section>
{/each}
