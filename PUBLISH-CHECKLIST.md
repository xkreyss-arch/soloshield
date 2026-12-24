# SoloShield publish checklist (after the SoloHost gate passes)

Gate first — do not publish until ALL of these are true:
- [ ] Pi account created (done 24 Dec 2026), email verified, Pi Browser signed in
- [ ] SoloHost menu visible in Pi Desktop on Naufal's computer
- [ ] Naufal confirms publishing the public repo + image

Then, in order:
1. Create the public GitHub repo `xkreyss-arch/soloshield`.
2. Push this folder to it (logo, previews, README, PRIVACY.md included).
3. Tag the release: `git tag v0.1.0 && git push origin v0.1.0`
   (this triggers `.github/workflows/publish-image.yml`, which builds
   linux/amd64 + linux/arm64 and pushes
   `ghcr.io/xkreyss-arch/soloshield:0.1.0`).
4. In GitHub → Packages → `soloshield`, set package visibility to
   **Public** and link it to the repo.
5. Verify an anonymous pull works from a clean environment:
   `docker pull ghcr.io/xkreyss-arch/soloshield:0.1.0`
   then run it and open `http://127.0.0.1:18771`.
6. Re-run the official SoloHost validator on `package/` (was OK locally).
7. In Pi Desktop → SoloHost, paste `package/docker-compose.yml` and
   `package/config_options.yml`, publish, and capture the SoloHost App ID.
8. Install SoloShield from the SoloHost catalog once and click through
   both checkers inside Pi Desktop (embedding check).
9. Register for Pi Next in the Developer Web Console (Hackathon tab);
   check the PiNet-integration requirement for SoloHost apps and stop if
   a KYC/deposit gate appears.
10. Record the demo video (≤3 min, public link) using the script in
    SUBMISSION.md, from the real running app.
11. Submit in the Developer Web Console with: SoloHost App ID,
    `logo-1024.png`, preview images (`preview-home.png`,
    `preview-dangerous.png`, `preview-package.png`), privacy policy URL
    (`https://github.com/xkreyss-arch/soloshield/blob/main/PRIVACY.md`),
    English name/description from SUBMISSION.md, video link.
12. Screenshot the submission confirmation and record the App ID +
    submission status. Deadline: 6 Jan 2027, 14:59 WIB.
