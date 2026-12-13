function setupFilterableTable(tableId, filterId, prevId, nextId, pageInfoId, pageSize) {
    const table = document.getElementById(tableId);
    const filterInput = document.getElementById(filterId);
    const pageInfo = document.getElementById(pageInfoId);
    const prevBtn = document.getElementById(prevId);
    const nextBtn = document.getElementById(nextId);
    if (!table || !filterInput || !pageInfo || !prevBtn || !nextBtn) return;

    const rows = Array.from(table.tBodies[0].rows);
    let page = 1;

    function matches(row) {
        const name = row.cells[0].textContent.toLowerCase();
        return name.includes(filterInput.value.trim().toLowerCase());
    }

    function render() {
        const visible = rows.filter(matches);
        const totalPages = Math.max(1, Math.ceil(visible.length / pageSize));
        page = Math.min(Math.max(page, 1), totalPages);
        const start = (page - 1) * pageSize;
        const end = start + pageSize;

        rows.forEach((row) => { row.style.display = 'none'; });
        visible.slice(start, end).forEach((row) => { row.style.display = ''; });

        pageInfo.textContent = 'Page ' + page + ' of ' + totalPages;
        prevBtn.disabled = page <= 1;
        nextBtn.disabled = page >= totalPages;
    }

    filterInput.addEventListener('input', () => { page = 1; render(); });
    prevBtn.addEventListener('click', () => { page -= 1; render(); });
    nextBtn.addEventListener('click', () => { page += 1; render(); });
    render();
}

setupFilterableTable('installed-apps', 'apps-filter', 'apps-prev', 'apps-next', 'apps-page-info', 20);
setupFilterableTable('vulnerabilities-table', 'vulns-filter', 'vulns-prev', 'vulns-next', 'vulns-page-info', 20);
