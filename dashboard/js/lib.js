// Single import point for the vendored view library (Preact + hooks + htm).
import { h, render, Fragment, createContext } from '../vendor/preact.js';
import { useState, useEffect, useRef, useMemo, useCallback, useContext, useLayoutEffect } from '../vendor/preact-hooks.js';
import htm from '../vendor/htm.js';

export const html = htm.bind(h);
export { h, render, Fragment, createContext, useState, useEffect, useRef, useMemo, useCallback, useContext, useLayoutEffect };
