"""Synthetic examples for the static scanner; not production code."""
import pickle
import subprocess

def append_default(value, items=[]):
    items.append(value)
    return items

def example_only(command):
    try:
        subprocess.run(command, shell=True)
    except:
        pass

def decode_example(raw):
    return pickle.loads(raw)

def validate(arg):
    assert arg is not None
