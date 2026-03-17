// Safe: shadcn/ui chart component — CSS custom properties via dangerouslySetInnerHTML
import React from "react";

function ChartStyle({ id, config }) {
  const cssVars = Object.entries(config).map(
    ([key, value]) => `--color-${key}: ${value.color};`
  );

  return (
    <style
      dangerouslySetInnerHTML={{
        __html: `.chart-${id} { ${cssVars.join(" ")} }`,
      }}
    />
  );
}

export { ChartStyle };
