<script lang="ts">
	import { apiRequest, notifyAuthChanged, setCsrfToken } from '$lib/api';
	import { generateSecurePassword } from '$lib/validation';

	let username = $state('');
	let password = $state('');
	let email = $state('');
	let mfaCode = $state('');
	let status = $state('');
	let err = $state('');

	async function doLogin(e: SubmitEvent) {
		e.preventDefault();
		err = '';
		status = '';
		try {
			const res = await apiRequest<{ username: string; csrf_token: string; requires_asn_challenge: boolean }>(
				'/api/v1/auth/login',
				{
					method: 'POST',
					body: { username, password, mfa_code: mfaCode || null }
				}
			);
			setCsrfToken(res.csrf_token);
			notifyAuthChanged();
			status = `Signed in as ${res.username}` + (res.requires_asn_challenge ? ' (new ASN verification recommended)' : '');
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}

	async function quickFill(u: string, pw: string) {
		username = u;
		password = pw;
	}

	async function doRegister(e: SubmitEvent) {
		e.preventDefault();
		err = '';
		status = '';
		try {
			await apiRequest('/api/v1/auth/register', {
				method: 'POST',
				body: { username, email, password }
			});
			status = 'Account created. Sign in below.';
		} catch (e2) {
			err = (e2 as Error).message;
		}
	}
</script>

<h1>Account Access</h1>
{#if err}<div class="alert-error" role="alert">{err}</div>{/if}
{#if status}<div class="alert-ok" role="status">{status}</div>{/if}

<div class="grid-two">
	<form class="card" onsubmit={doLogin}>
		<h2>Sign In</h2>
		<label for="login-user">Username</label>
		<input id="login-user" bind:value={username} required />
		<label for="login-pass">Password</label>
		<input id="login-pass" type="password" bind:value={password} required />
		<label for="login-mfa">TOTP / Recovery Code (if enabled)</label>
		<input id="login-mfa" bind:value={mfaCode} />
		<div style="display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.75rem;">
			<button type="submit" class="btn btn-primary">Sign In</button>
			<button type="button" class="btn" onclick={() => quickFill('sysop', 'ObolDevSysop!2026')}>Fill sysop (Dev)</button>
			<button type="button" class="btn" onclick={() => quickFill('alice', 'ObolDevAlice!2026')}>Fill alice (Dev)</button>
		</div>
	</form>

	<form class="card" onsubmit={doRegister}>
		<h2>Register</h2>
		<label for="reg-user">Username</label>
		<input id="reg-user" bind:value={username} required />
		<label for="reg-email">Email (AES-256-GCM encrypted)</label>
		<input id="reg-email" type="email" bind:value={email} required />
		<label for="reg-pass">Password (min 10 chars)</label>
		<input id="reg-pass" type="password" bind:value={password} required />
		<div style="display: flex; gap: 0.5rem; margin-top: 0.75rem;">
			<button type="button" class="btn" onclick={() => (password = generateSecurePassword())}>
				Generate Strong Password
			</button>
			<button type="submit" class="btn btn-primary">Create Account</button>
		</div>
	</form>
</div>

<style>
	.grid-two {
		display: grid;
		gap: 1rem;
		grid-template-columns: 1fr;
	}
	@media (min-width: 768px) {
		.grid-two {
			grid-template-columns: 1fr 1fr;
		}
	}
</style>
