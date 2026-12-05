/// <reference types="bun-types" />
import {
  existsSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs"
import { dirname, join, relative, resolve, sep } from "node:path"
import { build as buildWithEsbuild } from "esbuild"

export interface DeclarationBundleOptions {
  compilerOptions?: {
    baseUrl?: string
    paths?: Record<string, string[]>
  }
  external: string[]
  inputs: Record<string, string>
  outdir: string
  project: string
}

interface BuildConfig {
  assetLoader?: Record<string, "file" | "text">
  bundler?: "bun" | "esbuild"
  clientEntrypoints?: string[]
  entrypoints?: string[]
  external?: string[]
  dtsProject?: string
  emitTypes?: boolean
  bundleDeclarations?: (options: DeclarationBundleOptions) => Promise<void>
  declarationBundleCompilerOptions?: {
    baseUrl?: string
    paths?: Record<string, string[]>
  }
  minify?: boolean
  sourcemap?: "none" | "inline" | "external"
  target?: "node" | "browser"
  outdir?: string
  root?: string
  splitting?: boolean
  watch?: boolean
}

const isOutsideDirectory = (path: string) =>
  path === ".." || path.startsWith(`..${sep}`)

const getInferredEntrypointRoot = (entrypoints: string[]) => {
  const firstEntrypoint = entrypoints[0]
  if (firstEntrypoint === undefined) {
    throw new Error("At least one package entrypoint is required.")
  }
  let commonDirectory = dirname(resolve(firstEntrypoint))
  for (const entrypoint of entrypoints.slice(1)) {
    const entrypointDirectory = dirname(resolve(entrypoint))
    while (isOutsideDirectory(relative(commonDirectory, entrypointDirectory))) {
      const parentDirectory = dirname(commonDirectory)
      if (parentDirectory === commonDirectory) {
        throw new Error("Package entrypoints must share a common root.")
      }
      commonDirectory = parentDirectory
    }
  }
  return commonDirectory
}

const removeFilesWithSuffix = (dir: string, suffix: string) => {
  if (!existsSync(dir)) return

  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const entryPath = join(dir, entry.name)

    if (entry.isDirectory()) {
      removeFilesWithSuffix(entryPath, suffix)
      continue
    }

    if (entry.name.endsWith(suffix)) {
      rmSync(entryPath)
    }
  }
}

export const validateJavaScriptModules = async (dir: string) => {
  if (!existsSync(dir)) return

  const transpiler = new Bun.Transpiler({ loader: "js" })
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const entryPath = join(dir, entry.name)

    if (entry.isDirectory()) {
      await validateJavaScriptModules(entryPath)
      continue
    }

    if (!entry.name.endsWith(".js")) continue

    try {
      transpiler.scan(await Bun.file(entryPath).text())
    } catch (error) {
      throw new Error(`Invalid emitted JavaScript module: ${entryPath}`, {
        cause: error
      })
    }
  }
}

const relativeDeclarationSpecifier =
  /((?:\bfrom|\bimport)\s*\(?\s*)(["'])(\.{1,2}(?:\/[^"']*)?)\2/g

/**
 * Gives every relative import in emitted declarations its `.js` extension.
 * TypeScript's `node16` and `nodenext` resolution, which an ESM app may use,
 * resolves no extensionless relative import; bundled declarations have none.
 */
export const addDeclarationExtensions = (dir: string) => {
  if (!existsSync(dir)) return
  for (const entry of readdirSync(dir, {
    recursive: true,
    withFileTypes: true
  })) {
    if (!entry.isFile() || !entry.name.endsWith(".d.ts")) continue
    const file = join(entry.parentPath, entry.name)
    const source = readFileSync(file, "utf8")
    const rewritten = source.replace(
      relativeDeclarationSpecifier,
      (match, prefix: string, quote: string, specifier: string) => {
        if (/\.(?:[cm]?js|json|css)$/.test(specifier)) return match
        const target = resolve(dirname(file), specifier)
        if (existsSync(`${target}.d.ts`)) {
          return `${prefix}${quote}${specifier}.js${quote}`
        }
        if (existsSync(join(target, "index.d.ts"))) {
          return `${prefix}${quote}${specifier}/index.js${quote}`
        }
        return match
      }
    )
    if (rewritten !== source) writeFileSync(file, rewritten)
  }
}

export async function buildPackage({
  assetLoader,
  bundler = "bun",
  clientEntrypoints = [],
  entrypoints = ["./src/index.ts"],
  external = [],
  dtsProject,
  emitTypes = process.env.EMIT_TYPES !== "false",
  bundleDeclarations,
  declarationBundleCompilerOptions,
  minify = true,
  root,
  sourcemap = "external",
  splitting = false,
  target = "browser",
  outdir = "./dist/esm"
}: BuildConfig = {}) {
  rmSync(outdir, { force: true, recursive: true })
  if (entrypoints.length === 0) {
    throw new Error("At least one package entrypoint is required.")
  }
  const outputRoot = resolve(root ?? getInferredEntrypointRoot(entrypoints))
  const clientEntrypointSet = new Set(clientEntrypoints)
  if (
    clientEntrypoints.some(
      (clientEntrypoint) => !entrypoints.includes(clientEntrypoint)
    )
  ) {
    throw new Error("Client entrypoints must also be package entrypoints.")
  }
  const result =
    bundler === "esbuild"
      ? await buildWithEsbuild({
          bundle: true,
          define: { "process.env.NODE_ENV": JSON.stringify("production") },
          entryPoints: entrypoints,
          external,
          format: "esm",
          jsx: "automatic",
          loader: assetLoader,
          minify,
          outbase: outputRoot,
          outdir,
          platform: target,
          sourcemap: sourcemap === "none" ? false : sourcemap,
          splitting,
          target: "esnext"
        })
      : await Bun.build({
          define: { "process.env.NODE_ENV": JSON.stringify("production") },
          entrypoints,
          outdir,
          external,
          format: "esm",
          jsx: { development: false, runtime: "automatic" },
          minify,
          root,
          sourcemap,
          splitting,
          target
        })
  if ("success" in result && !result.success) {
    throw new AggregateError(result.logs, "Build failed")
  }
  for (const clientEntrypoint of clientEntrypointSet) {
    const relativeOutputPath = relative(outputRoot, resolve(clientEntrypoint))
    if (isOutsideDirectory(relativeOutputPath)) {
      throw new Error("Client entrypoints must be inside the package root.")
    }
    const outputPath = join(
      outdir,
      relativeOutputPath.replace(/\.[^.]+$/, ".js")
    )
    const contents = await Bun.file(outputPath).text()
    if (!contents.startsWith('"use client";')) {
      await Bun.write(outputPath, `"use client";\n${contents}`)
    }
  }

  if (sourcemap === "none") {
    removeFilesWithSuffix(outdir, ".map")
  }

  await validateJavaScriptModules(outdir)
  console.log("Build successful in ", outdir)

  if (emitTypes) {
    const project =
      dtsProject ??
      (existsSync("tsconfig.build.json")
        ? "tsconfig.build.json"
        : "tsconfig.json")
    const tsc = Bun.spawn(
      [
        "bunx",
        "tsc",
        "-p",
        project,
        "--emitDeclarationOnly",
        "--declaration",
        "--noEmit",
        "false",
        "--declarationMap",
        "false"
      ],
      {
        stdout: "inherit",
        stderr: "inherit"
      }
    )
    const exitCode = await tsc.exited

    if (exitCode !== 0) {
      throw new Error(`Declaration build failed with exit code ${exitCode}`)
    }

    console.log("Types emitted from ", project)

    if (bundleDeclarations === undefined) {
      addDeclarationExtensions("./dist")
    } else {
      const declarationInputs = Object.fromEntries(
        entrypoints.map((entrypoint) => {
          const relativeOutputPath = relative(outputRoot, resolve(entrypoint))
          if (isOutsideDirectory(relativeOutputPath)) {
            throw new Error(
              "Package entrypoints must be inside the package root."
            )
          }
          const declarationName = relativeOutputPath.replace(/\.[^.]+$/, "")
          return [declarationName, join(outdir, `${declarationName}.d.ts`)]
        })
      )
      await bundleDeclarations({
        compilerOptions: declarationBundleCompilerOptions,
        external,
        inputs: declarationInputs,
        outdir,
        project
      })
    }
  }

  return result
}
