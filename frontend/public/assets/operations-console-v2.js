(() => {
    'use strict';

    const money = new Intl.NumberFormat('vi-VN', { style: 'currency', currency: 'VND' });
    const count = new Intl.NumberFormat('vi-VN');
    const date = new Intl.DateTimeFormat('vi-VN', {
        dateStyle: 'short', timeStyle: 'short', timeZone: 'Asia/Ho_Chi_Minh'
    });
    const seedDate = '24/11/2026 08:00';
    const ready = 'Sẵn sàng';
    const pending = 'Chờ xử lý';
    const archived = 'Đã lưu trữ';
    const selling = 'Đang bán';
    const delivered = 'Đã giao';
    const enabled = 'Đang hoạt động';

    const text = (key, label) => ({ key, label });
    const number = (key, label, format = count, max = 100_000) => ({ key, label, format, max });

    function catalog(title, prefix, fields, statuses, rows) {
        return {
            title, prefix, fields, statuses, nextId: 501,
            records: rows.map(([id, status, ...values]) => ({
                id, status, updated: seedDate, values
            }))
        };
    }

    const catalogs = {
        PRODUCTS: catalog('Sản phẩm', 'SP', [
            text('name', 'Tên sản phẩm'), text('category', 'Danh mục'),
            number('price', 'Giá bán', money, 1_000_000_000), number('stock', 'Tồn kho')
        ], [selling, 'Hết hàng', 'Ngừng bán'], [
            ['SP-101', selling, 'Bóng tập Strike 5', 'Bóng đá', 325000, 84],
            ['SP-102', selling, 'Giày sân cỏ Ridge TF', 'Bóng đá', 745000, 28],
            ['SP-103', selling, 'Thảm tập Core 8 mm', 'Thể hình', 289000, 51],
            ['SP-104', 'Hết hàng', 'Vợt Swift 720', 'Cầu lông', 935000, 0],
            ['SP-105', selling, 'Bình nước Pace 750 ml', 'Phụ kiện', 119000, 120],
            ['SP-106', selling, 'Tạ tay Compact 4 kg', 'Thể hình', 249000, 32],
            ['SP-107', selling, 'Áo chạy bộ Aero', 'Chạy bộ', 349000, 68],
            ['SP-108', 'Ngừng bán', 'Túi thể thao Field 30', 'Phụ kiện', 399000, 3],
            ['SP-109', selling, 'Dây kháng lực Flex', 'Thể hình', 159000, 46]
        ]),
        CATEGORIES: catalog('Danh mục', 'DM', [
            text('name', 'Tên danh mục'), text('description', 'Mô tả'), number('position', 'Thứ tự')
        ], ['Hiển thị', 'Đang ẩn'], [
            ['DM-201', 'Hiển thị', 'Bóng đá', 'Giày, bóng và đồ tập sân cỏ', 1],
            ['DM-202', 'Hiển thị', 'Thể hình', 'Dụng cụ tập luyện tại nhà', 2],
            ['DM-203', 'Hiển thị', 'Chạy bộ', 'Trang phục và phụ kiện chạy bộ', 3],
            ['DM-204', 'Hiển thị', 'Cầu lông', 'Vợt và cầu tập luyện', 4],
            ['DM-205', 'Hiển thị', 'Phụ kiện', 'Túi, bình nước và phụ kiện', 5]
        ]),
        ORDERS: catalog('Đơn hàng', 'DH', [
            text('customer', 'Khách hàng'), text('product', 'Sản phẩm'),
            number('total', 'Tổng tiền', money, 1_000_000_000)
        ], [pending, 'Đang giao', delivered, 'Đã hủy'], [
            ['DH-2411', pending, 'KH-204', 'SP-103 · Thảm tập Core', 289000],
            ['DH-2410', 'Đang giao', 'KH-202', 'SP-102 · Giày Ridge TF', 745000],
            ['DH-2409', delivered, 'KH-201', 'SP-101 · Bóng Strike 5', 325000],
            ['DH-2408', delivered, 'KH-205', 'SP-107 · Áo chạy Aero', 349000],
            ['DH-2407', 'Đã hủy', 'KH-203', 'SP-104 · Vợt Swift', 935000],
            ['DH-2406', pending, 'KH-203', 'SP-105 · Bình Pace', 119000],
            ['DH-2405', delivered, 'KH-201', 'SP-109 · Dây Flex', 159000],
            ['DH-2404', delivered, 'KH-204', 'SP-106 · Tạ Compact', 249000]
        ]),
        RETURNS: catalog('Đổi trả', 'DT', [
            text('order', 'Mã đơn hàng'), text('reason', 'Lý do'), number('amount', 'Giá trị', money, 1_000_000_000)
        ], [pending, 'Đã duyệt', 'Từ chối'], [
            ['DT-301', pending, 'DH-2408', 'Đổi kích cỡ', 349000],
            ['DT-302', 'Đã duyệt', 'DH-2404', 'Đổi sản phẩm trùng', 249000],
            ['DT-303', 'Từ chối', 'DH-2409', 'Ngoài thời hạn đổi trả', 325000]
        ]),
        PROMOTIONS: catalog('Ưu đãi', 'UD', [
            text('name', 'Tên chương trình'), text('code', 'Mã ưu đãi'),
            number('discount', 'Giảm (%)', count, 100), number('limit', 'Giới hạn lượt')
        ], [enabled, 'Tạm dừng', 'Hết hạn'], [
            ['UD-401', enabled, 'Ưu đãi cuối tháng', 'SPORT15', 15, 120],
            ['UD-402', enabled, 'Phụ kiện tập luyện', 'CORE10', 10, 80],
            ['UD-403', 'Tạm dừng', 'Ngày hội chạy bộ', 'PACE20', 20, 60],
            ['UD-404', 'Hết hạn', 'Khuyến mãi đầu tháng', 'FIELD08', 8, 90]
        ]),
        CUSTOMERS: catalog('Khách hàng', 'KH', [
            text('name', 'Tên hiển thị'), text('segment', 'Nhóm khách'), text('region', 'Khu vực')
        ], [enabled, 'Tạm ngưng'], [
            ['KH-201', enabled, 'Hội viên Pace 201', 'Thân thiết', 'Miền Nam'],
            ['KH-202', enabled, 'Hội viên Core 202', 'Mới', 'Miền Bắc'],
            ['KH-203', enabled, 'Hội viên Ridge 203', 'Tiêu chuẩn', 'Miền Trung'],
            ['KH-204', enabled, 'Hội viên Field 204', 'Thân thiết', 'Miền Nam'],
            ['KH-205', 'Tạm ngưng', 'Hội viên Swift 205', 'Tiêu chuẩn', 'Miền Bắc']
        ]),
        ACCOUNTS: catalog('Tài khoản', 'TK', [
            text('name', 'Tên hiển thị'), text('username', 'Tên đăng nhập'), text('role', 'Vai trò')
        ], [enabled, 'Đã khóa'], [
            ['TK-101', enabled, 'Nhân viên quầy hàng', 'pos-desk-02', 'Nhân viên'],
            ['TK-102', enabled, 'Vận hành kho', 'inventory-desk-01', 'Nhân viên'],
            ['TK-103', 'Đã khóa', 'Tổng hợp vận hành', 'operations-review-03', 'Quản lý'],
            ['TK-104', enabled, 'Hỗ trợ đơn hàng', 'order-support-04', 'Nhân viên']
        ]),
        INTERNAL_EXPORT: catalog('Bản xuất dữ liệu', 'EXP', [
            text('name', 'Tên bản xuất'), text('format', 'Định dạng'), number('rows', 'Số dòng')
        ], [ready, pending, archived], [
            ['EXP-101', ready, 'Tổng hợp đơn hàng tháng 11', 'CSV', 724],
            ['EXP-102', pending, 'Đối soát tồn kho miền Nam', 'XLSX', 273],
            ['EXP-100', archived, 'Báo cáo giao nhận tháng 10', 'CSV', 412]
        ]),
        ADMIN_BACKUP: catalog('Bản sao lưu', 'BKP', [
            text('name', 'Tên bản sao'), text('scope', 'Phạm vi'), number('size', 'Dung lượng (MB)')
        ], [ready, pending, archived], [
            ['BKP-101', ready, 'Danh mục sản phẩm hàng ngày', 'Sản phẩm và tồn kho', 96],
            ['BKP-102', pending, 'Lịch sử đối soát kho', 'Phiếu xuất nhập', 48],
            ['BKP-100', archived, 'Tổng hợp vận hành tuần 46', 'Báo cáo tuần', 120]
        ]),
        SERVER_CONFIG: catalog('Cấu hình dịch vụ', 'CFG', [
            text('name', 'Tên thiết lập'), text('key', 'Khóa cấu hình'), text('value', 'Giá trị')
        ], [enabled, pending, archived], [
            ['CFG-101', enabled, 'Lịch cập nhật danh mục', 'catalog.refresh', '06:30 mỗi ngày'],
            ['CFG-102', pending, 'Lịch đối soát cuối ngày', 'orders.reconcile', '22:00 mỗi ngày'],
            ['CFG-100', archived, 'Quy tắc lưu báo cáo quý trước', 'reports.retention', '90 ngày']
        ]),
        ACTIVITY: catalog('Nhật ký vận hành', 'NK', [
            text('area', 'Phân hệ'), text('action', 'Thao tác'), text('reference', 'Đối tượng')
        ], [], [
            ['NK-104', '', 'Đơn hàng', 'Cập nhật trạng thái giao hàng', 'DH-2409'],
            ['NK-103', '', 'Bản sao lưu', 'Hoàn tất tạo bản sao', 'BKP-101'],
            ['NK-102', '', 'Sản phẩm', 'Cập nhật tồn kho', 'SP-106'],
            ['NK-101', '', 'Ưu đãi', 'Kích hoạt chương trình', 'UD-401']
        ])
    };

    const el = id => document.getElementById(id);
    const nav = document.querySelectorAll('nav [data-view]');
    const table = el('records');
    const search = el('record-search');
    const statusFilter = el('status-filter');
    const feedback = el('feedback');
    const dialog = el('record-dialog');
    const statusInput = el('record-status');
    const fields = el('record-fields');
    const remove = el('remove-record');
    const pageSize = 7;
    const recordLimit = 200;
    let view = Object.hasOwn(catalogs, document.body.dataset.initialView)
        ? document.body.dataset.initialView : 'OVERVIEW';
    let page = 0;
    let selected = null;

    function node(tag, value, className) {
        const element = document.createElement(tag);
        element.textContent = value;
        if (className) element.className = className;
        return element;
    }

    function option(value, label = value) {
        return new Option(label, value);
    }

    function button(label, action) {
        const element = node('button', label);
        element.type = 'button';
        element.addEventListener('click', action);
        return element;
    }

    function normalized(value) {
        return String(value).normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase();
    }

    function openView(next) {
        view = next;
        page = 0;
        search.value = '';
        statusFilter.replaceChildren(option('', 'Tất cả'), ...(catalogs[view]?.statuses ?? []).map(s => option(s)));
        feedback.textContent = '';
        render();
    }

    function renderOverview() {
        const orders = catalogs.ORDERS.records;
        const revenue = orders.filter(r => r.status === delivered).reduce((sum, order) => sum + order.values[2], 0);
        const metrics = [
            ['Sản phẩm đang bán', count.format(catalogs.PRODUCTS.records.filter(r => r.status === selling).length), 'PRODUCTS'],
            ['Đơn chờ xử lý', count.format(orders.filter(r => r.status === pending).length), 'ORDERS'],
            ['Doanh thu đã giao', money.format(revenue), 'ORDERS'],
            ['Ưu đãi đang chạy', count.format(catalogs.PROMOTIONS.records.filter(r => r.status === enabled).length), 'PROMOTIONS']
        ];
        el('metrics').replaceChildren(...metrics.map(([label, value, target]) => {
            const card = button('', () => openView(target));
            card.className = 'metric';
            card.append(node('span', label), node('strong', value));
            return card;
        }));
        el('recent-activity').replaceChildren(...catalogs.ACTIVITY.records.slice(0, 5).map(record =>
            node('li', `${record.values[0]} · ${record.values[1]} · ${record.values[2]}`)));
    }

    function render() {
        const isOverview = view === 'OVERVIEW';
        const isActivity = view === 'ACTIVITY';
        const current = catalogs[view];
        el('overview').hidden = !isOverview;
        el('catalog-panel').hidden = isOverview;
        el('add-record').hidden = isOverview || isActivity;
        el('view-title').textContent = current?.title ?? 'Tổng quan';
        nav.forEach(item => {
            if (item.dataset.view === view) item.setAttribute('aria-current', 'page');
            else item.removeAttribute('aria-current');
        });
        if (isOverview) {
            renderOverview();
            return;
        }
        el('status-label').hidden = isActivity;
        const headings = ['Mã', ...current.fields.map(f => f.label), ...(isActivity ? [] : ['Trạng thái']),
            'Cập nhật', ...(isActivity ? [] : ['Thao tác'])];
        el('record-columns').replaceChildren(...headings.map(label => {
            const heading = node('th', label);
            heading.scope = 'col';
            return heading;
        }));
        const query = normalized(search.value.trim());
        const records = current.records.filter(r =>
            (!statusFilter.value || r.status === statusFilter.value)
            && normalized([r.id, ...r.values].join(' ')).includes(query));
        const last = Math.max(0, Math.ceil(records.length / pageSize) - 1);
        page = Math.min(page, last);
        const start = page * pageSize;
        table.replaceChildren();
        for (const record of records.slice(start, start + pageSize)) {
            const row = table.insertRow();
            row.insertCell().append(node('span', record.id, 'record-code'));
            current.fields.forEach((field, index) => {
                const value = record.values[index];
                const cell = row.insertCell();
                cell.textContent = field.format ? field.format.format(value) : value;
                if (field.format) cell.className = 'number';
            });
            if (!isActivity) row.insertCell().append(node('span', record.status, 'tag'));
            row.insertCell().textContent = record.updated;
            if (!isActivity) {
                const detail = button('Chi tiết', () => edit(record));
                detail.setAttribute('aria-label', `Chi tiết ${record.id}`);
                row.insertCell().append(detail);
            }
        }
        el('record-count').textContent = records.length
            ? `${start + 1}–${Math.min(start + pageSize, records.length)} / ${records.length} bản ghi`
            : '0 bản ghi';
        el('empty').hidden = records.length > 0;
        el('prev-page').disabled = page === 0;
        el('next-page').disabled = page === last;
    }

    function edit(record) {
        const current = catalogs[view];
        selected = record;
        el('dialog-title').textContent = record ? 'Chi tiết bản ghi' : 'Thêm bản ghi';
        el('record-id').textContent = record?.id ?? '';
        el('record-id').hidden = !record;
        fields.replaceChildren(...current.fields.map((field, index) => {
            const label = node('label', field.label);
            const input = document.createElement('input');
            input.name = field.key;
            input.required = true;
            if (field.format) {
                input.type = 'number';
                input.min = '0';
                input.max = String(field.max);
                input.step = '1';
            } else {
                input.maxLength = 100;
                input.addEventListener('input', () => input.setCustomValidity(''));
            }
            input.value = record?.values[index] ?? '';
            label.append(input);
            return label;
        }));
        statusInput.replaceChildren(...current.statuses.map(s => option(s)));
        if (record) statusInput.value = record.status;
        remove.hidden = !record;
        dialog.showModal();
    }

    function recordActivity(action, id) {
        const activity = catalogs.ACTIVITY;
        activity.records.unshift({
            id: `NK-${activity.nextId++}`, updated: date.format(new Date()),
            values: [catalogs[view].title, action, id]
        });
        if (activity.records.length > recordLimit) activity.records.pop();
    }

    function resetFilters() {
        search.value = '';
        statusFilter.value = '';
        page = 0;
        render();
    }

    nav.forEach(item => item.addEventListener('click', () => openView(item.dataset.view)));
    el('open-activity').addEventListener('click', () => openView('ACTIVITY'));
    el('clear-filters').addEventListener('click', resetFilters);
    search.addEventListener('input', () => { page = 0; render(); });
    statusFilter.addEventListener('change', () => { page = 0; render(); });
    el('prev-page').addEventListener('click', () => { page--; render(); });
    el('next-page').addEventListener('click', () => { page++; render(); });
    el('add-record').addEventListener('click', () => {
        if (catalogs[view].records.length >= recordLimit) {
            feedback.textContent = 'Danh sách đã đạt giới hạn bản ghi.';
            return;
        }
        edit(null);
    });
    el('cancel-edit').addEventListener('click', () => dialog.close());
    remove.addEventListener('click', () => {
        if (!selected || !window.confirm(`Xóa bản ghi ${selected.id}?`)) return;
        const records = catalogs[view].records;
        records.splice(records.indexOf(selected), 1);
        recordActivity('Xóa bản ghi', selected.id);
        feedback.textContent = `Đã xóa bản ghi ${selected.id}.`;
        dialog.close();
        render();
    });
    el('record-form').addEventListener('submit', event => {
        event.preventDefault();
        const current = catalogs[view];
        const inputs = [...fields.querySelectorAll('input')];
        for (const input of inputs) {
            if (!input.value.trim()) {
                input.setCustomValidity('Nhập nội dung cho trường này.');
                input.reportValidity();
                return;
            }
        }
        const record = selected ?? { id: `${current.prefix}-${current.nextId++}` };
        record.values = inputs.map(input => input.type === 'number' ? input.valueAsNumber : input.value.trim());
        record.status = statusInput.value;
        record.updated = date.format(new Date());
        if (!selected) current.records.unshift(record);
        recordActivity(selected ? 'Cập nhật bản ghi' : 'Thêm bản ghi', record.id);
        dialog.close();
        resetFilters();
        feedback.textContent = `Đã lưu bản ghi ${record.id}.`;
    });
    openView(view);
})();
