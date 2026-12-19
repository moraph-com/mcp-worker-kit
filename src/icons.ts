/**
 * @file Icons (MCP 2025-11-25): small images a client can show next to the server, a tool, a prompt or a resource,
 * in its menus and pickers. They're optional, and clients that don't show icons ignore them.
 *
 * `src` is an `https:` URL or a `data:` URI with the image inline. Clients that show icons must support PNG and JPEG,
 * and should support SVG and WebP. Icons are checked at startup ({@link iconProblem}), so a bad one stops the Worker
 * from starting instead of reaching a client.
 */

/** One icon (MCP `Icon`). */
export interface Icon {
  /** An `https:` URL, or a `data:image/…` URI with the image inline. */
  src: string;
  /** The image's media type, such as `image/png` or `image/svg+xml`. */
  mimeType?: string;
  /** Sizes it suits, each `WxH` (`48x48`) or `any` for a scalable image such as SVG. Absent: any size. */
  sizes?: string[];
  /** The background it's drawn for. Absent: either. */
  theme?: 'light' | 'dark';
}

/**
 * Why a list of icons can't be sent, or null if it can. Only `https:` and inline `data:image/` sources are allowed:
 * an `http:` icon would load over a connection anyone on the network can change, and a `javascript:` or `file:` one
 * has no place in a client's interface.
 */
export function iconProblem(icons: unknown): string | null {
  if (icons === undefined) return null;
  if (!Array.isArray(icons) || !icons.length) return 'icons must be a non-empty list';
  for (const icon of icons as Partial<Record<string, unknown>>[]) {
    const { src, mimeType, sizes, theme, ...rest } = icon ?? {};
    if (Object.keys(rest).length) return `an icon has an unknown field (${Object.keys(rest).join(', ')})`;
    if (typeof src !== 'string' || !/^(https:\/\/|data:image\/[a-z0-9.+-]+[;,])[^\s\p{Cc}]+$/iu.test(src))
      return 'an icon src must be an https: URL or a data:image/ URI';
    if (
      mimeType !== undefined &&
      (typeof mimeType !== 'string' || !/^image\/[a-z0-9.+-]+(\s*;\s*[a-z0-9-]+=[^;\s]+)*$/i.test(mimeType))
    )
      return 'an icon mimeType must be an image type, such as image/png';
    if (
      sizes !== undefined &&
      (!Array.isArray(sizes) || !sizes.length || sizes.some((s) => typeof s !== 'string' || !/^(\d+x\d+|any)$/.test(s)))
    )
      return 'icon sizes must be a non-empty list of WxH or any';
    if (theme !== undefined && theme !== 'light' && theme !== 'dark') return 'an icon theme must be light or dark';
  }
  return null;
}

/** `{ icons }` when there are any, for spreading into a listing; nothing otherwise. */
export const withIcons = (icons: Icon[] | undefined) => (icons ? { icons } : {});
