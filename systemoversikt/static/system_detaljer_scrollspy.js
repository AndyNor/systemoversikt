/*
 * 2026-12-07: Scrollspy for system detail “Hopp til” links in the left sidemeny.
 * Highlights the section currently in view while scrolling.
 * Init waits for DOM – script is loaded from <head> via ekstrajavascript.
 * 2026-12-07: Fix last-section / hash targets (e.g. #anchor_leverandortilgang) –
 * section titles use scroll-margin-top:150px, so the heading never reaches an
 * offset below that; also guard short last sections and click/hash selection.
 * 2026-12-07: Stretch #main_menu to #main_content height so sticky Hopp til
 * stays on screen for the whole page scroll (not only while the short menu lasts).
 */
(function () {
	'use strict';

	function init() {
		var nav = document.querySelector('.system-detalj-scrollspy');
		if (!nav) {
			return;
		}

		var menu = document.getElementById('main_menu');
		var content = document.getElementById('main_content');

		function syncMenuHeight() {
			if (!menu || !content) {
				return;
			}
			menu.style.minHeight = '';
			var contentHeight = content.offsetHeight;
			if (contentHeight > menu.offsetHeight) {
				menu.style.minHeight = contentHeight + 'px';
			}
		}

		syncMenuHeight();
		window.addEventListener('load', syncMenuHeight);
		window.addEventListener('resize', syncMenuHeight);
		if (typeof ResizeObserver !== 'undefined' && content) {
			var resizeTimer = null;
			var observer = new ResizeObserver(function () {
				if (resizeTimer) {
					window.clearTimeout(resizeTimer);
				}
				resizeTimer = window.setTimeout(syncMenuHeight, 50);
			});
			observer.observe(content);
		}
		// Graphs / late layout can grow the page after first paint.
		window.setTimeout(syncMenuHeight, 300);
		window.setTimeout(syncMenuHeight, 1500);

		var links = Array.prototype.slice.call(nav.querySelectorAll('a[href^="#"]'));
		if (!links.length) {
			return;
		}

		var sections = [];
		links.forEach(function (link) {
			var id = link.getAttribute('href').slice(1);
			var el = document.getElementById(id);
			if (el) {
				sections.push({ id: id, el: el, link: link });
			}
		});
		if (!sections.length) {
			return;
		}

		var activeId = null;
		// Must be >= .system-detalj-seksjon-tittel { scroll-margin-top: 150px }.
		var topOffset = 160;
		var lockUntil = 0;

		function sectionIdsInclude(id) {
			for (var i = 0; i < sections.length; i++) {
				if (sections[i].id === id) {
					return true;
				}
			}
			return false;
		}

		function setActive(id) {
			if (!id || id === activeId) {
				return;
			}
			activeId = id;
			links.forEach(function (link) {
				var isActive = link.getAttribute('href') === '#' + id;
				link.classList.toggle('is-active', isActive);
				if (isActive) {
					link.setAttribute('aria-current', 'location');
				} else {
					link.removeAttribute('aria-current');
				}
			});
		}

		function lockActive(id, ms) {
			setActive(id);
			lockUntil = Date.now() + (ms || 900);
		}

		function nearDocumentBottom() {
			var scrollPos = window.pageYOffset || document.documentElement.scrollTop;
			var viewport = window.innerHeight || document.documentElement.clientHeight;
			var docHeight = Math.max(
				document.body.scrollHeight,
				document.documentElement.scrollHeight
			);
			return scrollPos + viewport >= docHeight - 48;
		}

		function updateFromScroll() {
			if (Date.now() < lockUntil) {
				return;
			}

			// Last section is often too short to scroll its heading to topOffset.
			if (nearDocumentBottom()) {
				setActive(sections[sections.length - 1].id);
				return;
			}

			var current = sections[0].id;
			for (var i = 0; i < sections.length; i++) {
				var top = sections[i].el.getBoundingClientRect().top - topOffset;
				if (top <= 0) {
					current = sections[i].id;
				} else {
					break;
				}
			}
			setActive(current);
		}

		var ticking = false;
		function onScrollOrResize() {
			if (ticking) {
				return;
			}
			ticking = true;
			window.requestAnimationFrame(function () {
				ticking = false;
				updateFromScroll();
			});
		}

		function activateFromHash() {
			var id = location.hash ? location.hash.slice(1) : '';
			if (id && sectionIdsInclude(id)) {
				lockActive(id, 1200);
				return true;
			}
			return false;
		}

		links.forEach(function (link) {
			link.addEventListener('click', function () {
				var id = link.getAttribute('href').slice(1);
				if (sectionIdsInclude(id)) {
					lockActive(id, 1200);
				}
			});
		});

		window.addEventListener('scroll', onScrollOrResize, { passive: true });
		window.addEventListener('resize', onScrollOrResize, { passive: true });
		window.addEventListener('hashchange', function () {
			activateFromHash();
		});

		if (!activateFromHash()) {
			updateFromScroll();
		} else {
			// Browser may finish hash-scrolling after DOMContentLoaded.
			window.setTimeout(updateFromScroll, 150);
			window.setTimeout(updateFromScroll, 500);
		}
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();
