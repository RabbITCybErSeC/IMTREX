import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "IMTREX",
  version: packageJson.version,
  copyright: `© ${currentYear}, IMTREX.`,
  meta: {
    title: "IMTREX — Autonomous penetration testing console",
    description: "Console for the LLM-driven autonomous penetration testing system",
  },
};
