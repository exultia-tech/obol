<script lang="ts">
	import { onMount } from 'svelte';
	import { apiRequest, type PortalPollView, type PortalReleaseItem, type PortalSummary } from '$lib/api';
	import {
		coverGradient,
		SITE_NEWS,
		SPOTLIGHT_PICK,
		STAFF_INTERVIEWS,
		USER_RECOMMENDATIONS
	} from '$lib/portal_data';
	import { formatBytes } from '$lib/validation';

	let summary = $state<PortalSummary | null>(null);
	let releaseTab = $state<'latest' | 'freeleech' | 'logs'>('latest');
	let activityTab = $state<'forums' | 'releases'>('forums');
	let selectedPollIdx = $state<number>(0);
	let pollMsg = $state('');
	let pollErr = $state('');

	async function loadHome() {
		try {
			summary = await apiRequest<PortalSummary>('/api/v1/portal/home');
		} catch {
			// Fallback to static showcase values if daemon unreachable.
		}
	}

	function visibleReleases(): PortalReleaseItem[] {
		const list = summary?.recent_releases ?? [];
		if (releaseTab === 'freeleech') {
			const fl = list.filter((r) => r.freeleech_type !== 'none');
			return (fl.length ? fl : list).slice(0, 5);
		}
		if (releaseTab === 'logs') {
			const logs = list.filter((r) => r.log_score >= 95);
			return (logs.length ? logs : list).slice(0, 5);
		}
		return list.slice(0, 5);
	}

	async function submitPollVote(poll: PortalPollView) {
		pollMsg = '';
		pollErr = '';
		try {
			const updated = await apiRequest<PortalPollView>(`/api/v1/forums/threads/${poll.thread_id}/poll/vote`, {
				method: 'POST',
				body: { answer_index: selectedPollIdx }
			});
			if (summary) {
				summary = { ...summary, featured_poll: updated };
			}
			pollMsg = 'Vote recorded.';
		} catch (e) {
			pollErr = `${(e as Error).message} — sign in via Account to vote`;
		}
	}

	function totalVotes(poll: PortalPollView): number {
		return poll.counts.reduce((acc, c) => acc + c, 0);
	}

	onMount(() => {
		void loadHome();
	});
</script>

<div class="portal-grid">
	<aside aria-label="Archive Sidebar">
		<section class="panel">
			<div class="panel-head">
				<span>Spotlight Archive</span>
				<a href="/torrents" style="font-size: 0.8rem;">Catalog</a>
			</div>
			<div class="panel-body">
				<div class="cover-art" style={`background: ${coverGradient(SPOTLIGHT_PICK.title)}; border-radius: 6px; margin-bottom: 0.65rem;`}>
					<span class="cover-art-cat">{SPOTLIGHT_PICK.category}</span>
					<div>
						<div>{SPOTLIGHT_PICK.title}</div>
						<div style="font-size: 0.78rem; opacity: 0.9;">{SPOTLIGHT_PICK.creator} [{SPOTLIGHT_PICK.year}]</div>
					</div>
				</div>
				<div style="font-size: 0.85rem; margin-bottom: 0.45rem;">{SPOTLIGHT_PICK.formatSummary}</div>
				<p class="muted" style="font-size: 0.85rem; margin: 0 0 0.5rem;">{SPOTLIGHT_PICK.blurb}</p>
				<div class="tag-row">
					{#each SPOTLIGHT_PICK.tags as tag}
						<span class="badge">{tag}</span>
					{/each}
				</div>
			</div>
		</section>

		<section class="panel">
			<div class="panel-head">
				<span>Steward Recommendations</span>
				<a href="/collections" style="font-size: 0.8rem;">Collections</a>
			</div>
			<div class="panel-body" style="display: grid; gap: 0.75rem;">
				{#each USER_RECOMMENDATIONS as rec}
					<div style="display: flex; gap: 0.6rem; align-items: flex-start;">
						<div
							style={`width: 48px; height: 60px; flex-shrink: 0; border-radius: 4px; background: ${coverGradient(rec.title)}; border: 1px solid var(--border-subtle);`}
						></div>
						<div style="font-size: 0.84rem; min-width: 0;">
							<div class="muted" style="font-size: 0.76rem;">Curated by {rec.recommendedBy.join(', ')}</div>
							<a href={`/torrents?q=${encodeURIComponent(rec.title)}`}><strong>{rec.title}</strong></a>
							<span> [{rec.year}]</span>
							<div class="muted">{rec.creator}</div>
						</div>
					</div>
				{/each}
			</div>
		</section>

		<section class="panel">
			<div class="panel-head">
				<span>Top Archive Contributors</span>
				<a href="/top10" style="font-size: 0.8rem;">Most Mirrored</a>
			</div>
			<div class="panel-body" style="padding: 0;">
				<table>
					<tbody>
						{#if summary && summary.top_uploaders.length > 0}
							{#each summary.top_uploaders as row}
								<tr>
									<td><strong>{row.username}</strong></td>
									<td style="text-align: right;">{row.uploads}</td>
								</tr>
							{/each}
						{:else}
							<tr><td><strong>sysop</strong></td><td style="text-align: right;">3</td></tr>
							<tr><td><strong>archivist</strong></td><td style="text-align: right;">2</td></tr>
						{/if}
					</tbody>
				</table>
			</div>
		</section>

		<section class="panel">
			<div class="panel-head">
				<span>Governance Poll</span>
				{#if summary?.featured_poll}
					<a href="/forums" style="font-size: 0.8rem;">Discuss</a>
				{/if}
			</div>
			<div class="panel-body">
				{#if summary?.featured_poll}
					{@const poll = summary.featured_poll}
					{@const sumVotes = totalVotes(poll)}
					<p style="font-weight: 600; margin-top: 0;">{poll.question}</p>
					{#if pollErr}<div class="alert-error">{pollErr}</div>{/if}
					{#if pollMsg}<div class="alert-ok">{pollMsg}</div>{/if}
					<form
						onsubmit={(e) => {
							e.preventDefault();
							void submitPollVote(poll);
						}}
					>
						{#each poll.answers as ans, idx}
							{@const pct = sumVotes > 0 ? Math.round(((poll.counts[idx] ?? 0) / sumVotes) * 100) : 0}
							<div style="margin-bottom: 0.45rem;">
								<label style="display: flex; align-items: center; gap: 0.4rem; font-weight: 500; font-size: 0.86rem;">
									<input
										type="radio"
										name="home-poll"
										style="width: auto;"
										value={idx}
										checked={selectedPollIdx === idx}
										onchange={() => (selectedPollIdx = idx)}
									/>
									<span>{ans}</span>
									<span class="muted" style="margin-left: auto;">{poll.counts[idx] ?? 0} ({pct}%)</span>
								</label>
								<div class="poll-bar-track">
									<div class="poll-bar-fill" style={`width: ${pct}%;`}></div>
								</div>
							</div>
						{/each}
						<button type="submit" class="btn btn-primary" style="margin-top: 0.25rem;">Vote</button>
					</form>
				{:else}
					<p class="muted" style="margin: 0;">No active poll yet — create one in <a href="/forums">Forums</a>.</p>
				{/if}
			</div>
		</section>

		<section class="panel">
			<div class="panel-head"><span>Federation Health</span></div>
			<div class="panel-body">
				<ul class="stat-list">
					<li><span class="muted">Registered Stewards</span><strong>{summary?.users_count ?? 0}</strong></li>
					<li><span class="muted">Discussion Threads</span><strong>{summary?.threads_count ?? 0}</strong></li>
					<li><span class="muted">Active Swarm Nodes</span><strong>{summary?.active_peers ?? 0}</strong></li>
					<li><span class="muted">DB_KEY Vault</span><strong style="color: var(--success);">Encrypted</strong></li>
				</ul>
			</div>
		</section>

		<section class="panel">
			<div class="panel-head"><span>Archive Catalog Stats</span></div>
			<div class="panel-body">
				<ul class="stat-list">
					<li><span class="muted">Archive Groups</span><strong>{summary?.groups_count ?? 0}</strong></li>
					<li><span class="muted">.torrent Manifests</span><strong>{summary?.torrents_count ?? 0}</strong></li>
					<li><span class="muted">Curated Collections</span><strong>{summary?.collages_count ?? 0}</strong></li>
					<li><span class="muted">Mirror Requests</span><strong>{summary?.requests_count ?? 0} ({summary?.requests_filled_count ?? 0} fulfilled)</strong></li>
					<li><span class="muted">Completed Mirrors</span><strong>{summary?.total_snatches ?? 0}</strong></li>
				</ul>
			</div>
		</section>
	</aside>

	<div class="main-col">
		<section class="panel">
			<div class="panel-head">
				<div class="tabs-row" role="tablist" aria-label="Latest archives filter">
					<button
						type="button"
						class:active={releaseTab === 'latest'}
						class="tab-btn"
						onclick={() => (releaseTab = 'latest')}
					>
						Latest Archives
					</button>
					<button
						type="button"
						class:active={releaseTab === 'freeleech'}
						class="tab-btn"
						onclick={() => (releaseTab = 'freeleech')}
					>
						Sponsored Mirrors
					</button>
					<button
						type="button"
						class:active={releaseTab === 'logs'}
						class="tab-btn"
						onclick={() => (releaseTab = 'logs')}
					>
						Verified Manifests
					</button>
				</div>
				<a href="/torrents" style="font-size: 0.85rem;">Browse catalog →</a>
			</div>
			<div class="panel-body">
				{#if visibleReleases().length > 0}
					<div class="cover-strip">
						{#each visibleReleases() as item}
							<article class="cover-card">
								<a href={`/torrents?q=${encodeURIComponent(item.name)}`} style="text-decoration: none;">
									<div class="cover-art" style={`background: ${coverGradient(item.name)};`}>
										<span class="cover-art-cat">{item.format}</span>
										<div style="font-size: 0.86rem; line-height: 1.25;">{item.name}</div>
									</div>
								</a>
								<div class="cover-meta">
									<div>
										<a href={`/torrents?q=${encodeURIComponent(item.name)}`}><strong>{item.name}</strong></a>
										{#if item.release_year}<span class="muted"> [{item.release_year}]</span>{/if}
									</div>
									<div class="muted">{item.media} · {formatBytes(item.size_bytes)}</div>
									<div class="muted">
										Seeders {item.seeders} · by <strong>{item.uploader_username}</strong>
									</div>
								</div>
							</article>
						{/each}
					</div>
				{:else}
					<p class="muted" style="margin: 0;">No archives published yet. Visit <a href="/upload">Publish</a> to submit a .torrent package.</p>
				{/if}
			</div>
		</section>

		<section class="panel">
			<div class="panel-head">
				<div class="tabs-row" role="tablist" aria-label="Latest activity tabs">
					<button
						type="button"
						class:active={activityTab === 'forums'}
						class="tab-btn"
						onclick={() => (activityTab = 'forums')}
					>
						Recent Discussions
					</button>
					<button
						type="button"
						class:active={activityTab === 'releases'}
						class="tab-btn"
						onclick={() => (activityTab = 'releases')}
					>
						Recent Manifests Table
					</button>
				</div>
				<a href={activityTab === 'forums' ? '/forums' : '/torrents'} style="font-size: 0.85rem;">Show all →</a>
			</div>
			<div class="table-scroll">
				{#if activityTab === 'forums'}
					<table>
						<tbody>
							{#if summary && summary.recent_threads.length > 0}
								{#each summary.recent_threads as t}
									<tr>
										<td>
											<a href="/forums"><strong>{t.title}</strong></a>
											<span class="badge" style="margin-left: 0.4rem;">{t.forum_name}</span>
										</td>
										<td style="text-align: right;" class="muted">
											by <strong>{t.author_username}</strong> · {t.post_count} posts
										</td>
									</tr>
								{/each}
							{:else}
								<tr><td class="muted">No discussions yet.</td></tr>
							{/if}
						</tbody>
					</table>
				{:else}
					<table>
						<thead>
							<tr>
								<th>Archive Package</th>
								<th>Distribution / Format</th>
								<th>Size</th>
								<th>Contributor</th>
							</tr>
						</thead>
						<tbody>
							{#each summary?.recent_releases ?? [] as r}
								<tr>
									<td>
										<a href={`/torrents?q=${encodeURIComponent(r.name)}`}><strong>{r.name}</strong></a>
										{#if r.release_year}<span class="muted"> ({r.release_year})</span>{/if}
									</td>
									<td>{r.media} / {r.format} ({r.encoding})</td>
									<td>{formatBytes(r.size_bytes)}</td>
									<td>{r.uploader_username}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				{/if}
			</div>
		</section>

		<div id="news">
			{#each SITE_NEWS as article, i}
				<article class="panel" id={article.id}>
					<div class="panel-head">
						<span>{article.title}</span>
						<span class="muted" style="font-weight: 400; font-size: 0.82rem;">
							by {article.author} · {article.postedAgo} · <a href="/forums">[Discuss]</a>
						</span>
					</div>
					<div class="panel-body">
						{#each article.paragraphs as para}
							<p style="margin-top: 0;">{para}</p>
						{/each}
						{#if article.highlights}
							<ul style="margin: 0.5rem 0 0; padding-left: 1.25rem;">
								{#each article.highlights as item}
									<li>{item}</li>
								{/each}
							</ul>
						{/if}
						{#if i === 1}
							<h3 style="margin: 1rem 0 0.4rem; font-size: 0.95rem;">Maintainer &amp; Curator Notes</h3>
							{#each STAFF_INTERVIEWS as interview}
								<details class="spoiler">
									<summary>{interview.staffName} — {interview.role}</summary>
									<div style="margin-top: 0.6rem; display: grid; gap: 0.6rem; font-size: 0.9rem;">
										{#each interview.qna as item}
											<div>
												<strong>{item.q}</strong>
												<div class="muted">{item.a}</div>
											</div>
										{/each}
									</div>
								</details>
							{/each}
						{/if}
					</div>
				</article>
			{/each}
		</div>
	</div>
</div>
