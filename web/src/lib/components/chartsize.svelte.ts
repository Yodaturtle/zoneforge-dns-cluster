// The actual width of a chart.
//
// A chart should not shrink but reflow: the line uses the available width,
// the font keeps its size. For that the viewBox must match the real pixel
// width, which only the browser knows.

/**
 * Reports the width of an element and updates it on resize.
 *
 * @param fallback Width as long as nothing was measured.
 */
export function measuredWidth(fallback = 900) {
  let width = $state(fallback);

  function observe(node: HTMLElement) {
    const observer = new ResizeObserver((entries) => {
      const measured = Math.round(entries[0].contentRect.width);
      if (measured > 0) width = measured;
    });

    observer.observe(node);
    return { destroy: () => observer.disconnect() };
  }

  return {
    get value() { return width; },
    observe,
  };
}

// Both charts carry only two time labels - start and end of the period - so
// no axis label thinning is needed.
