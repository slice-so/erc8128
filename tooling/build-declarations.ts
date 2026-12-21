import { cpSync, existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { isAbsolute, join } from "node:path"
import { rolldown } from "rolldown"
import { dts } from "rolldown-plugin-dts"
import type { DeclarationBundleOptions } from "./build"

const removeDeclarationFiles = (dir: string) => {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const entryPath = join(dir, entry.name)

    if (entry.isDirectory()) {
      removeDeclarationFiles(entryPath)
      continue
    }

    if (entry.name.endsWith(".d.ts")) {
      rmSync(entryPath)
    }
  }
}

export const bundleDeclarationTypes = async ({
  aliases = {},
  inputs,
  outdir
}: DeclarationBundleOptions) => {
  for (const input of Object.values(inputs)) {
    if (!existsSync(input)) {
      throw new Error(`Declaration entrypoint not found: ${input}`)
    }
  }

  const bundled = Object.keys(aliases)
  const bundleOutdir = mkdtempSync(join(tmpdir(), "slice-declarations-"))
  try {
    const bundle = await rolldown({
      input: inputs,
      // Bundle just the emitted declarations and their explicit path aliases.
      // Following bare imports can pull private Worker source into a public SDK.
      external: (source, importer) =>
        !!importer &&
        !source.startsWith(".") &&
        !isAbsolute(source) &&
        !bundled.some(
          (name) => source === name || source.startsWith(`${name}/`)
        ),
      tsconfig: false,
      resolve: { alias: aliases, extensions: [".d.ts"] },
      plugins: [
        dts({
          tsconfig: false,
          dtsOnly: true,
          sourcemap: false,
          generator: "oxc"
        })
      ]
    })

    // The declaration plugin replaces the output extension with .d.ts.
    await bundle.write({
      chunkFileNames: "types-[hash].js",
      dir: bundleOutdir,
      entryFileNames: "[name].js",
      format: "es"
    })
    await bundle.close()

    removeDeclarationFiles(outdir)
    cpSync(bundleOutdir, outdir, { recursive: true })
  } finally {
    rmSync(bundleOutdir, { force: true, recursive: true })
  }

  console.log("Types bundled into ", outdir)
}
