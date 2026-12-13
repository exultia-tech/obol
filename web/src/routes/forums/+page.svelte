<script lang="ts">
	import { onMount } from 'svelte';
	import { apiRequest, type ForumThreadSummary } from '$lib/api';

	interface RenderedPost {
		id: number;
		author_id: number;
		body_html: string;
		created_at: string;
	}

	let threads = $state<ForumThreadSummary[]>([]);
	let activeTitle = $state('');
	let activePosts = $state<RenderedPost[]>([]);
	let title = $state('');
	let body = $state('');
	let statusMsg = $state('');
	let err = $state('');

	async function loadThreads() {
		err = '';
		try {
			threads = await apiRequest<ForumThreadSummary[]>('/api/v1/forums/threads');
		} catch (e2) {
			err = `${(e2 as Error).message} — sign in via Account to read and post in forums.`;
		}
	}

	async function openThread(t: ForumThreadSummary) {
		err = '';
		try {
			const res = await apiRequest<{ thread: { title: string }; posts: RenderedPost[] }>(`/api/v1/forums/threads/${t.id}`);
			activeTitle = res.thread.title;
			activePosts = res.posts;
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}

	async function postThread(e: SubmitEvent) {
		e.preventDefault();
		err = '';
		statusMsg = '';
		try {
			const res = await apiRequest<{ thread: { id: number } }>('/api/v1/forums/threads', {
				method: 'POST',
				body: { forum_id: 1, title, body_bbcode: body }
			});
			title = '';
			body = '';
			statusMsg = `Created thread #${res.thread.id}.`;
			await loadThreads();
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}

	onMount(() => {
		void loadThreads();
	});
</script>

<h1>Community Forums</h1>
{#if err}<div class="alert-error" role="alert">{err}</div>{/if}
{#if statusMsg}<div class="alert-ok" role="status">{statusMsg}</div>{/if}

<div class="portal-grid">
	<form class="card" onsubmit={postThread}>
		<h2 style="margin-top: 0;">New Thread</h2>
		<label for="forum-title">Thread Title</label>
		<input id="forum-title" bind:value={title} required />
		<label for="forum-body" style="margin-top: 0.5rem;">First Post (Safe BBCode)</label>
		<textarea id="forum-body" rows="5" bind:value={body} required></textarea>
		<button type="submit" class="btn btn-primary" style="margin-top: 0.75rem;">Publish Thread</button>
	</form>

	<div>
		<section class="panel">
			<div class="panel-head"><span>Recent Discussions ({threads.length})</span></div>
			<div class="table-scroll">
				<table>
					<thead>
						<tr>
							<th>Topic</th>
							<th>Forum</th>
							<th>Author</th>
							<th>Posts</th>
						</tr>
					</thead>
					<tbody>
						{#each threads as t}
							<tr>
								<td>
									<button
										type="button"
										style="background: none; border: none; color: var(--accent); font: inherit; font-weight: 600; cursor: pointer; padding: 0; text-align: left;"
										onclick={() => openThread(t)}
									>
										{t.title}
									</button>
								</td>
								<td><span class="badge">{t.forum_name}</span></td>
								<td>{t.author_username}</td>
								<td>{t.post_count}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>

		{#if activeTitle}
			<section class="panel">
				<div class="panel-head"><span>{activeTitle}</span></div>
				<div class="panel-body" style="display: grid; gap: 0.75rem;">
					{#each activePosts as post}
						<article class="card" style="margin-bottom: 0; background: var(--bg-canvas);">
							<div class="muted" style="font-size: 0.8rem; margin-bottom: 0.35rem;">
								Post #{post.id} · Author ID {post.author_id}
							</div>
							<div>{@html post.body_html}</div>
						</article>
					{/each}
				</div>
			</section>
		{/if}
	</div>
</div>
