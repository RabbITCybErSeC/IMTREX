export const DEFAULT_LOCALE = "en" as const;

export const LOCALE_OPTIONS = [{ value: "en", label: "English" }] as const;

export type Locale = (typeof LOCALE_OPTIONS)[number]["value"];

export const en = {
  common: {
    allCompanies: "All companies",
    searchCompanies: "Search companies",
    loading: "Loading...",
    preview: "Preview",
    editor: "Editor",
    download: "Download",
    save: "Save",
    saving: "Saving...",
  },
  workspace: {
    previewTitle: "File preview",
    tailPreview: "Showing the last 256 KiB of this large file.",
    binaryUnsupported: "A binary file cannot be previewed.",
    imageTooLarge: "This image is larger than 10 MiB and cannot be previewed inline.",
    svgAsSource: "SVG files are shown as text source and are never rendered as images.",
    loadFailed: "The preview failed to load.",
  },
  settings: {
    appearanceTitle: "Theme and language",
    appearanceDescription:
      "Choose the interface theme preset and locale. English is the default language; additional locales can be added under web/src/i18n/.",
    themePresetLabel: "Theme preset",
    themeDefault: "Default",
    themeNeon: "Neon (opt-in)",
    localeLabel: "Language",
    localeDescription: "English is the default language and fallback for every screen.",
  },
  navigation: {
    taskFolder: "Open task folder",
    workerFolder: "Open worker folder",
  },
} as const;

export type Dictionary = typeof en;

export const dictionaries: Record<Locale, Dictionary> = {
  en,
};

export function getDictionary(locale: Locale): Dictionary {
  return dictionaries[locale] ?? en;
}
