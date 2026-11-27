"""Sandbox target app: realistic local checkout service (FastAPI + SQLAlchemy).

DATABASE_URL env var selects SQLite (default app.db) or Postgres.
"""
from __future__ import annotations

import os

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./app.db")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
Session = sessionmaker(bind=engine)
Base = declarative_base()


class Item(Base):
    __tablename__ = "items"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    price_cents = Column(Integer, nullable=False)
    stock = Column(Integer, nullable=False, default=0)


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    item_id = Column(Integer, nullable=False)
    qty = Column(Integer, nullable=False)
    total_cents = Column(Integer, nullable=False)


Base.metadata.create_all(engine)

app = FastAPI(title="demo-checkout")


class CheckoutReq(BaseModel):
    item_id: int
    qty: int = 1


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/items")
def list_items():
    with Session() as s:
        return [{"id": i.id, "name": i.name, "price_cents": i.price_cents, "stock": i.stock}
                for i in s.query(Item).all()]


@app.post("/checkout")
def checkout(req: CheckoutReq):
    with Session() as s:
        item = s.query(Item).get(req.item_id)
        if item is None:
            raise HTTPException(404, "item not found")
        if item.stock < req.qty:
            raise HTTPException(409, "out of stock")
        item.stock -= req.qty
        order = Order(item_id=item.id, qty=req.qty, total_cents=item.price_cents * req.qty)
        s.add(order)
        s.commit()
        return {"order_id": order.id, "total_cents": order.total_cents, "remaining_stock": item.stock}


def seed():
    with Session() as s:
        if s.query(Item).count() == 0:
            s.add_all([
                Item(id=1, name="Widget", price_cents=999, stock=10),
                Item(id=2, name="Gadget", price_cents=2499, stock=5),
            ])
            s.commit()


if __name__ == "__main__":
    seed()
