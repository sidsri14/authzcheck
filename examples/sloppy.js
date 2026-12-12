app.get("/admin/users", async (req, res) => {});
const o = await Order.findById(req.params.id);
await Order.deleteOne({ _id: req.params.id });
if (req.user.role === "admin") next();
// EXAMPLE ONLY - DO NOT USE
