# humannode.io

One Vercel project: the site and the exposure check. No build step.

- `index.html`: the whole site. Pages open by address: `#research`, `#services`, `#pricing`, `#partners`, `#about`, `#check`, `#contact`, `#incident`, `#privacy`, `#terms`. Old addresses such as `#exposure-check`, `#sweep` and `/threat-matrix` still open the right page.
- `api/check.js`: the exposure check (version 3). The page posts to `/api/check`.
- `api/contact.js`: sends contact requests by email. The current contact page does not use it.
- `threat-matrix-2026.pdf`: kept so existing links still work.

## Settings in Vercel
- `PERPLEXITY_API_KEY`: needed for the web search part of the check. Set it for Production and Preview.
- `ALLOWED_ORIGINS`: only if the domain changes (comma-separated).
- Add a Vercel Firewall rate limit on `/api/check`. The built-in limit is best effort only.

## How the exposure check decides
A headline appears only when code has proved it. Web findings need an exact quote. The code opens the source page and drops the finding unless the quote is there, the page is about that organisation, and the quote supports the headline. Ratings follow fixed rules. People are described by role, never by name. To update sector incidents, edit `SECTOR_INTEL`.

## Still to add
- Registered company name, number and address, in the privacy notice and website terms.
