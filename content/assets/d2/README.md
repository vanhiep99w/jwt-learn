# Diagram icons

Vendored from [D2 Icons](https://icons.d2lang.com/) so rendering and reading the site do not require third-party image requests:

| File | Download source | Upstream collection |
| --- | --- | --- |
| `redis.svg` | <https://icons.d2lang.com/dev/redis.svg> | Devicon |

Product names and logos remain the trademarks of their respective owners; usage does not imply endorsement.

`source.config.ts` allowlists only this directory using `assetsRoot`. In a page under `content/docs/<section>/`, use `icon: ../../assets/d2/redis.svg`. The docs-kit build embeds the SVG as a data URL in both light and dark outputs. Keep this directory small; do not put untrusted SVG or symlinks here.
