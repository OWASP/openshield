// Render the real component with the existing Vite JSX pipeline and React SSR.
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const server = await createServer({ server: { middlewareMode: true }, appType: 'custom' });
try {
  const { default: ComparisonChart } = await server.ssrLoadModule('/src/components/compliance/ComparisonChart.jsx');
  const { I18nState } = await server.ssrLoadModule('/src/i18n/I18nState.js');
  const { translate } = await server.ssrLoadModule('/src/i18n/messages.js');
  let count = 0;
  for (const locale of ['en', 'es']) {
    for (const trend of [[], undefined, null]) {
      const html = renderToStaticMarkup(createElement(I18nState.Provider,
        { value: { t: (key) => translate(locale, key) } }, createElement(ComparisonChart, { trend })));
      assert.ok(html.includes(translate(locale, 'compliance.history.unavailable')));
      assert.ok(html.includes(translate(locale, 'compliance.history.description')));
      assert.ok(!html.includes('recharts'), 'unavailable history must not render chart axes or series');
      assert.ok(!html.includes('100%'));
      count++;
    }
  }
  console.log(`All ${count} compliance history rendering cases passed`);
} finally {
  await server.close();
}
