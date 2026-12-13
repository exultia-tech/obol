export interface NewsEntry {
	id: string;
	title: string;
	author: string;
	postedAgo: string;
	paragraphs: string[];
	highlights?: string[];
}

export interface StaffInterview {
	staffName: string;
	role: string;
	qna: { q: string; a: string }[];
}

export interface RecommendationPick {
	title: string;
	year: number;
	creator: string;
	recommendedBy: string[];
	category: string;
	tags: string[];
}

export const SPOTLIGHT_PICK = {
	title: 'Global Ocean Bathymetry & Lidar Mosaic v3',
	year: 2026,
	creator: 'Coastal GeoConsortium',
	category: 'datasets',
	formatSummary: 'GeoTIFF / Parquet · SHA-256 Verified · Sponsored Mirror',
	tags: ['geospatial', 'open-data', 'cc-by-4.0'],
	blurb:
		'Featured preservation package — multi-terabyte coastal elevation tiles replicated across university and community seed nodes via single canonical .torrent swarm.'
};

export const USER_RECOMMENDATIONS: RecommendationPick[] = [
	{
		title: 'Reproducible Alpine & Debian RootFS Snapshots',
		year: 2026,
		creator: 'Deterministic Builds WG',
		recommendedBy: ['curator', 'archivist'],
		category: 'software',
		tags: ['reproducible-builds', 'iso', 'sha256']
	},
	{
		title: 'Parallel Systems Architecture & Consensus Monograph',
		year: 2025,
		creator: 'M. Lindqvist (CC-BY)',
		recommendedBy: ['sysop'],
		category: 'documents',
		tags: ['systems', 'distributed', 'open-access']
	},
	{
		title: 'Public Domain Field Recordings Archive (1958-1979)',
		year: 2026,
		creator: 'Regional Acoustic Heritage Trust',
		recommendedBy: ['steward', 'ferryman'],
		category: 'preservation',
		tags: ['public-domain', 'cultural-heritage', 'wav-lossless']
	},
	{
		title: 'Common Crawl Cleaned Stem Subset 2025-Q4',
		year: 2025,
		creator: 'Open Corpus Collective',
		recommendedBy: ['curator', 'alice'],
		category: 'datasets',
		tags: ['nlp', 'parquet', 'open-science']
	}
];

export const SITE_NEWS: NewsEntry[] = [
	{
		id: 'news-3',
		title: 'Obol 0.1 Release — Federated BitTorrent Archival Engine (Rust + PG18)',
		author: 'sysop',
		postedAgo: 'Today',
		paragraphs: [
			'Welcome to the Obol preservation cluster. Obol is engineered to keep multi-gigabyte research datasets, reproducible software images, and public-domain cultural archives online long after central HTTP mirrors expire.',
			'By embedding the high-concurrency peer coordinator inside obold alongside PostgreSQL 18 full-text indexing, every published .torrent preserves immutable SHA-1/piece integrity, O(1) download splicing, and strict RAM-only DB_KEY data minimization.'
		],
		highlights: [
			'PostgreSQL 18 GIN + trigram catalog indexing across datasets, software ISOs, documents, and preservation bundles',
			'Canonical .torrent info slicing with zero re-encoding overhead and BEP 12 / source-flag consistency',
			'Out-of-process manifest/checksum verification and SSRF-locked preview proxy in obol-sandbox',
			'Self-service institutional data retention inspection and erasure workflows (/privacy)'
		]
	},
	{
		id: 'news-2',
		title: 'Sponsored Mirror Grants & Long-Tail Seeding Credits',
		author: 'curator',
		postedAgo: '4 days ago',
		paragraphs: [
			'Stewards who seed underrepresented datasets earn Obol seeding credits continuously based on swarm scarcity and retention duration. Credits can be converted on /bonus into Bandwidth Grants so researchers can pull heavy corpora without penalizing share ratio.',
			'Help choose next week’s priority mirror collection in the Community Governance Poll in the sidebar.'
		]
	},
	{
		id: 'news-1',
		title: 'Archival Provenance, Checksum Verification & Charter Updates',
		author: 'archivist',
		postedAgo: '2 weeks ago',
		paragraphs: [
			'Submissions on /upload must clearly declare license or provenance metadata (e.g., CC-BY, MIT/Apache, Public Domain, or authorized institutional backup) and attach checksum logs when available for automated validation in obol-sandbox.'
		]
	}
];

export const STAFF_INTERVIEWS: StaffInterview[] = [
	{
		staffName: 'curator',
		role: 'Archive Maintainer & Systems Architect',
		qna: [
			{
				q: '1.) Why distribute archival corpora and OS images over BitTorrent instead of object storage?',
				a: 'Single-origin S3 buckets regularly go dark when grants expire or egress bills spike. Content-addressed .torrent files verify every 256 KiB piece cryptographically and let any participating university, lab, or homelab keep the archive alive.'
			},
			{
				q: '2.) What sets Obol apart technically?',
				a: 'One Rust binary unifies web APIs, background job loops, and swarm announce state behind PostgreSQL 18 full-text search and zero-plaintext-PII AES-256-GCM encryption at rest.'
			}
		]
	},
	{
		staffName: 'ferryman',
		role: 'Mirror Operations & Retention Steward',
		qna: [
			{
				q: '1.) Why call transfer credits Obols?',
				a: 'In classical lore an obol pays the ferryman for passage; here Obols measure sustained bandwidth stewardship so low-seed historical datasets stay replicated across multiple nodes.'
			},
			{
				q: '2.) How can contributors help immediately?',
				a: 'Check /requests for unmirrored datasets, seed existing public-domain bundles, or curate themed collections under /collections.'
			}
		]
	}
];

export const WIKI_SECTIONS = [
	{
		title: '1. Permissible Archival Content & Provenance Charter',
		items: [
			'Obol is strictly built for verifiable BitTorrent-based archival distribution: open-access scientific datasets, reproducible open-source OS/compiler artifacts, public-domain texts/media, Creative Commons works, and authorized institutional backups.',
			'Every submission should include accurate release year, origin/publisher, license or public-domain provenance tags, and verifiable checksums when available.'
		]
	},
	{
		title: '2. Privacy by Design & Data Minimization Model',
		items: [
			'RAM-only DB_KEY: Contact emails, announce keys, TOTP secrets, IP history logs, and direct messages are encrypted with AES-256-GCM prior to PostgreSQL storage.',
			'Blind Keyed HMAC-SHA256 Indexes: Announce authentication performs O(1) HMAC lookup without exposing raw credentials or decrypting tables in SQL.',
			'Retention & Erasure (/privacy): Access IP history expires automatically under retention TTL policies, and contributors can trigger self-service expunge requests at any time.'
		]
	},
	{
		title: '3. Swarm Stewardship, Share Ratio & Bandwidth Grants',
		items: [
			'Share Ratio = Uploaded Bytes / Downloaded Bytes. Activating a Sponsored Bandwidth Grant token allows pulling a large dataset for 72 hours without counting download bytes against ratio.',
			'Requests (/requests) let members pool upload bandwidth credits as pledges to incentivize mirroring missing datasets or legacy documentation.'
		]
	}
];

const ART_GRADIENTS = [
	'linear-gradient(135deg, #27374d 0%, #526d82 55%, #e0a94f 100%)',
	'linear-gradient(135deg, #1b2430 0%, #51557e 55%, #d6d5a8 100%)',
	'linear-gradient(135deg, #1e2d24 0%, #33673b 55%, #8ecae6 100%)',
	'linear-gradient(135deg, #2f1b25 0%, #7d2e68 55%, #f2a65a 100%)',
	'linear-gradient(135deg, #102542 0%, #2b59c3 55%, #4cc38a 100%)'
];

export function coverGradient(seed: string): string {
	let h = 0;
	for (let i = 0; i < seed.length; i++) {
		h = (h * 31 + seed.charCodeAt(i)) >>> 0;
	}
	return ART_GRADIENTS[h % ART_GRADIENTS.length];
}
