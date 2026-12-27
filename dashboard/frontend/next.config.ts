import type { NextConfig } from "next";

// Plain files that Flask serves, so nobody who installs psamvault needs Node.
const config: NextConfig = {
  output: "export",
  devIndicators: false,
  // The pages are committed, so an unchanged page has to give unchanged files.
  generateBuildId: () => "pages",
};

export default config;
