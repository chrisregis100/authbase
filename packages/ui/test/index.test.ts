import { describe, expect, it } from 'vitest';

import * as ui from '../src/index.js';

describe('@authbase/ui public API', () => {
  it('exports the Phase 1 primitives needed by apps/web', () => {
    expect(ui.cn).toBeTypeOf('function');
    expect(ui.Button).toBeTypeOf('function');
    expect(ui.buttonVariants).toBeTypeOf('function');
    expect(ui.Input).toBeTypeOf('function');
    expect(ui.Label).toBeTypeOf('function');
    expect(ui.FormField).toBeTypeOf('function');
    expect(ui.Alert).toBeTypeOf('function');
    expect(ui.ErrorBanner).toBeTypeOf('function');
    expect(ui.Card).toBeTypeOf('function');
    expect(ui.Dialog).toBeTypeOf('function');
    expect(ui.ConfirmDialog).toBeTypeOf('function');
    expect(ui.Badge).toBeTypeOf('function');
    expect(ui.Tabs).toBeTypeOf('function');
    expect(ui.Table).toBeTypeOf('function');
    expect(ui.List).toBeTypeOf('function');
    expect(ui.Skeleton).toBeTypeOf('function');
    expect(ui.Spinner).toBeTypeOf('function');
  });
});
