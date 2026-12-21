#let data = json("data.json")
#set document(title: "Invoice " + data.invoice_number)
#set page(paper: "a4", margin: 18mm, footer: context align(center, text(8pt)[Page #counter(page).display() of #counter(page).final().first()]))
#set text(size: 11pt, lang: "en")

#image("logo.png", width: 36pt)
= Invoice #data.invoice_number

#data.globals.company \
To: #data.client_name

#table(
  columns: (1fr, auto),
  align: (left, right),
  stroke: (x: none, y: 0.5pt + luma(80%)),
  inset: (x: 0pt, y: 6pt),
  table.header[*Description*][*Amount*],
  ..data.lines.map(l => (l.description, l.amount)).flatten(),
  table.footer[*Total*][*#data.total*],
)
