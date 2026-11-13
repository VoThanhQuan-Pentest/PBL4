package com.flarefitness.monitor.ui;

import static org.junit.jupiter.api.Assertions.*;
import java.time.LocalDateTime;
import java.util.Map;
import org.junit.jupiter.api.Test;

class SocFormatTest {
    @Test void formatsUtcExactlyOnceAndHandlesMissingValues() {
        assertEquals("13/11/2026 07:01:02",SocFormat.time(LocalDateTime.of(2026,11,13,0,1,2)));
        assertEquals("—",SocFormat.time(null));
        assertEquals("8.556",SocFormat.count(8556));
        assertEquals("18.8741",SocFormat.coordinate(18.87406469559816,true));
        assertEquals("—",SocFormat.coordinate(null,false));
        assertEquals("Không hợp lệ",SocFormat.coordinate(Double.NaN,true));
        assertEquals("Không hợp lệ",SocFormat.coordinate(181.0,false));
        assertEquals("Nội bộ: 2.298",SocFormat.scopes(Map.of("private",2298L)));
        assertEquals("Đã áp dụng",SocFormat.label("APPLIED"));
    }
}
