/// <reference types="vitest" />
// Configure Vitest (https://vitest.dev/config/)
import {defineConfig} from 'vite';
import dts from 'vite-plugin-dts';
import {readdirSync, readFileSync, writeFileSync} from 'node:fs';

/** Mirror every .d.ts as .d.cts, so TypeScript sees CommonJS types for `require`. */
function writeCommonJsTypes(): void {
    const files = readdirSync('dist', {recursive: true, encoding: 'utf8'}).filter((name) => name.endsWith('.d.ts'));
    for (const file of files.map((name) => `dist/${name}`)) {
        const source = readFileSync(file, 'utf8');
        writeFileSync(file.replace(/\.d\.ts$/, '.d.cts'), source.replace(/(['"]\.{1,2}\/[^'"]+)\.js(['"])/g, '$1.cjs$2'));
    }
}

export default defineConfig({
    build: {
        lib: {
            entry: 'src/index.ts',
            formats: ['es', 'cjs'],
            // .cjs is required: with "type": "module", Node treats every .js file as ESM.
            fileName: (format) => format === 'cjs' ? 'index.cjs' : `index.${format}.js`
        },
        rollupOptions: {
            external: ["crypto"],
        },
        sourcemap: true,
        target: 'node20'
    },
    plugins: [dts({afterBuild: writeCommonJsTypes})]
});
