import { fireEvent, render, screen } from '@testing-library/react';
import React from 'react';
import { describe, expect, it } from 'vitest';

import StudioApp from './StudioApp';

describe('StudioApp', () => {
  it('shows the topbar tabs and empty chat/browser states before any run', () => {
    render(<StudioApp disableBoot />);

    expect(screen.getByRole('tab', { name: 'Agent' }).getAttribute('aria-selected')).toBe('true');
    expect(screen.getByRole('tab', { name: 'Evidence' }).getAttribute('aria-selected')).toBe('false');
    expect(screen.getByText('Give the agent a task')).toBeTruthy();
    expect(screen.getByText('No browser session yet')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Run' })).toBeTruthy();
  });

  it('fills the composer when the example prompt is clicked', () => {
    render(<StudioApp disableBoot />);

    fireEvent.click(screen.getByText(/Example task/i));
    const input = screen.getByLabelText('Message the agent') as HTMLTextAreaElement;
    expect(input.value).toContain('Larkspur Market');
  });

  it('toggles the labelled Protection switch between On and Off', () => {
    render(<StudioApp disableBoot />);

    const toggle = screen.getByRole('switch', { name: 'Protection' });
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-checked')).toBe('true');
  });
});
