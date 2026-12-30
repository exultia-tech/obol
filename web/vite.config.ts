import adapter from '@sveltejs/adapter-node';
import { sveltekit } from '@sveltejs/kit/vite';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [
		sveltekit({
			adapter: adapter(),
			preprocess: vitePreprocess(),
			alias: {
				$lib: 'src/lib'
			}
		})
	],
	server: {
		proxy: {
			'/api': 'http://127.0.0.1:8080',
			'/announce': 'http://127.0.0.1:8080',
			'/scrape': 'http://127.0.0.1:8080',
			'/healthz': 'http://127.0.0.1:8080'
		}
	}
});
