import { describe, expect, it } from "vitest";
import { toQueryString } from "../api/client";
import { describeChange } from "./format";
import { alertTypeLabel } from "./labels";

describe("toQueryString", () => {
  it("repeats array values and skips empty ones", () => {
    expect(toQueryString({ severity: ["high", "low"], q: "", page: 2, status: undefined })).toBe(
      "?severity=high&severity=low&page=2",
    );
  });
  it("keeps false, which is a real filter value", () => {
    expect(toQueryString({ is_false_positive: false })).toBe("?is_false_positive=false");
  });
  it("escapes user input", () => {
    expect(toQueryString({ q: "a&b=c" })).toBe("?q=a%26b%3Dc");
  });
});

describe("describeChange", () => {
  it("does not divide by zero", () => {
    expect(describeChange(5, 0)).toBe("前一時段沒有警報");
    expect(describeChange(0, 0)).toBe("與前一時段相同");
  });
  it("reports direction", () => {
    expect(describeChange(15, 10)).toBe("比前一時段多 50%");
    expect(describeChange(5, 10)).toBe("比前一時段少 50%");
  });
});

it("shows unknown alert types unchanged", () => {
  expect(alertTypeLabel("brute_force")).toBe("暴力破解");
  expect(alertTypeLabel("new_detector")).toBe("new_detector");
});
